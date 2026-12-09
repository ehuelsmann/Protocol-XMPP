package Protocol::XMPP::Component::Stream;

use strict;
use warnings;
use parent -norequire, qw(Protocol::XMPP::Stream);

use Digest::SHA qw(sha1_hex);
use XML::SAX ();
use Protocol::XMPP::Component::Handler;

sub domain { shift->{domain} }

sub _validated_domain {
	my $self = shift;
	my $domain = $self->domain;
	die "component domain is required\n" unless defined($domain) && $domain =~ /\S/;
	die "component domain contains invalid characters\n" if $domain =~ /['\"<>\s]/;
	return $domain;
}

sub preamble {
	my $self = shift;
	my $domain = $self->_validated_domain;
	return [
		qq{<?xml version='1.0' ?>},
		$self->_ref_to_xml([
			'stream:stream',
			to => $domain,
			xmlns => 'jabber:component:accept',
			'xmlns:stream' => 'http://etherx.jabber.org/streams',
			version => '1.0',
			_unterminated => 1,
		]),
	];
}

sub reset {
	my $self = shift;
	delete $self->{remote_opened};
	delete $self->{features_complete};
	delete $self->{component_auth_future};
	delete $self->{component_auth_state};
	my $handler = Protocol::XMPP::Component::Handler->new(
		stream => $self
	);
	$self->{handler} = $handler;

	{
		local $XML::SAX::ParserPackage = 'XML::LibXML::SAX::ChunkParser';
		$self->{sax} = XML::SAX::ParserFactory->parser(
			Handler => $self->{handler}
		) or die "No SAX parser could be found";
	};
	$self->{data} = '';
	return $self;
}

sub authenticate {
	my $self = shift;
	my %args = @_;

	if(my $pending = $self->{component_auth_future}) {
		return $pending unless $pending->is_ready;
	}

	my $secret = exists $args{secret} ? $args{secret} : $self->{secret};
	$self->{secret} = $secret if defined $secret;

	my $stream_id = $self->{remote_stream_id};
	return $self->_failed_future(
		$self->{component_stream_id_error} || 'component auth failed: remote stream id is missing'
	) unless defined $stream_id && length $stream_id;
	return $self->_failed_future(
		'component auth failed: shared secret is missing'
	) unless defined $secret && length $secret;

	my $f = $self->new_future;
	$self->{component_auth_future} = $f;
	$self->{component_auth_state} = 'pending';

	my $digest = sha1_hex($stream_id . $secret);
	$self->write_xml([
		'handshake',
		_content => $digest,
	]);
	return $f;
}

sub _set_component_login_state {
	my $self = shift;
	my ($authorised, $loggedin) = @_;

	$self->{authorised} = $authorised;
	$self->dispatch_event(
		$authorised ? 'authorised' : 'unauthorised'
	) if $self->can('dispatch_event');

	$self->{loggedin} = $loggedin;
	$self->dispatch_event($loggedin ? 'login' : 'logout') if $self->can('dispatch_event');
	return $self;
}

sub _complete_login_future {
	my $self = shift;
	my ($ok, $message) = @_;
	return $self unless $self->can('login_complete');

	my $f = $self->login_complete;
	return $self unless $f && !$f->is_ready;
	$ok ? $f->done : $f->fail($message);
	return $self;
}

sub _component_auth_pending {
	my $self = shift;
	my $f = $self->{component_auth_future} or return 0;
	return 0 if $f->is_ready;
	return (($self->{component_auth_state} || '') ne 'ready');
}

sub _component_auth_ready {
	my $self = shift;
	return (($self->{component_auth_state} || '') eq 'ready');
}

sub _is_stanza_xml_ref {
	my $self = shift;
	my ($xml_ref) = @_;
	return 0 unless ref($xml_ref) eq 'ARRAY' && @$xml_ref;
	my $name = $xml_ref->[0] // '';
	return ($name eq 'message' || $name eq 'presence' || $name eq 'iq');
}

sub _failed_future {
	my $self = shift;
	my ($message) = @_;
	my $f = $self->new_future;
	$f->fail($message);
	return $f;
}

sub write_xml {
	my $self = shift;
	my ($xml_ref) = @_;

	if($self->_is_stanza_xml_ref($xml_ref) && !$self->_component_auth_ready) {
		return $self->_failed_future('component stanza rejected: authenticate first');
	}

	return $self->SUPER::write_xml(@_);
}

sub dispatch_event {
	my $self = shift;
	my ($type) = @_;

	if(
		($type || '') =~ /\A(?:message|presence|subscription)\z/
		&& !$self->_component_auth_ready
	) {
		$self->debug("Ignoring pre-auth stanza event [$type]") if $self->can('debug');
		return $self;
	}

	my $super = Protocol::XMPP::Stream->can('dispatch_event');
	return $super ? $super->($self, @_) : $self;
}

sub _component_auth_succeeded {
	my $self = shift;
	return $self if(($self->{component_auth_state} || '') eq 'ready');

	if(my $f = $self->{component_auth_future}) {
		$f->done unless $f->is_ready;
	}

	$self->{component_auth_state} = 'ready';
	$self->_set_component_login_state(1, 1);
	$self->_complete_login_future(1);
	$self->invoke_event(component_ready => );
	$self->invoke_event(login_success => );
	return $self;
}

sub _component_auth_failed {
	my $self = shift;
	my ($message) = @_;
	$message = defined($message) && length($message) ? $message : 'component auth failed';
	return $self if(($self->{component_auth_state} || '') eq 'failed');
	return $self if(($self->{component_auth_state} || '') eq 'ready');

	if(my $f = $self->{component_auth_future}) {
		$f->fail($message) unless $f->is_ready;
	}

	$self->{component_auth_state} = 'failed';
	$self->_set_component_login_state(0, 0);
	$self->_complete_login_future(0, $message);
	$self->invoke_event(component_auth_failed => $message);
	$self->invoke_event(login_fail => $message);
	return $self;
}

sub _component_auth_stream_error {
	my $self = shift;
	my ($condition) = @_;
	return $self unless $self->_component_auth_pending;
	$condition = defined($condition) && length($condition) ? $condition : 'stream-error';
	$self->_component_auth_failed('component auth failed: ' . $condition);
}

sub _component_auth_remote_closed {
	my $self = shift;
	return $self unless $self->_component_auth_pending;
	$self->_component_auth_failed(
		'component auth failed: stream closed before handshake response'
	);
}

sub on_data {
	my $self = shift;
	my ($data) = @_;

	if(defined $data && $data =~ m{<stream:error\b.*?</stream:error>}s) {
		my ($payload) = $data =~ m{<stream:error\b[^>]*>(.*?)</stream:error>}s;
		my ($condition) = ($payload // '') =~ m{<([A-Za-z0-9:_-]+)\b};
		$condition =~ s{^[^:]+:}{} if defined $condition;
		$self->_component_auth_stream_error($condition);
	}

	return $self->SUPER::on_data(@_);
}

1;

__END__

=head1 NAME

Protocol::XMPP::Component::Stream - XEP-0114 external component stream support

=head1 SYNOPSIS

 my $stream = Protocol::XMPP::Component::Stream->new(
     hostname => '127.0.0.1',
     domain => 'weather.example.test',
     secret => 'shared-secret',
     on_queued_write => sub {
         # pull queued frames with $stream->extract_write and send to socket
     },
 );

 # 1. Send opening stream preamble.
 $stream->write_text($_) for @{$stream->preamble};

 # 2. Feed the inbound remote stream header (contains id='...').
 $stream->on_data(
     q{<stream:stream xmlns='jabber:component:accept' xmlns:stream='http://etherx.jabber.org/streams' id='abc123'>}
 );

 # 3. Start handshake authentication.
 my $auth_f = $stream->authenticate;

 # 4. Feed inbound <handshake/> response to complete auth.
 $stream->on_data('<handshake/>');

 $auth_f->get;

=head1 DESCRIPTION

L<Protocol::XMPP::Component::Stream> subclasses L<Protocol::XMPP::Stream> for
XEP-0114 external components (C<jabber:component:accept>). It reuses the base
stream queueing and stanza helpers, while replacing client SASL login with the
component handshake flow.

=head1 METHODS

=head2 preamble

Returns the XML declaration and opening C<stream:stream> for the component
profile. The namespace is always C<jabber:component:accept> in this release.

=head2 authenticate

Starts XEP-0114 handshake authentication and returns a L<Future>. The method:

=over 4

=item * requires a captured remote stream id

=item * requires a shared secret (from C<secret =E<gt> ...> or constructor)

=item * sends C<E<lt>handshakeE<gt>sha1_hex(id . secret)E<lt>/handshakeE<gt>>

=item * resolves when inbound C<E<lt>handshake/> is received

=back

Failure futures include actionable messages for missing stream id, missing
secret, stream errors, and remote close before handshake completion.

=head1 EVENTS

In addition to existing stream events, component auth emits:

=over 4

=item * C<component_ready>

=item * C<component_auth_failed>

=back

Compatibility events C<login_success> and C<login_fail> are also emitted.

=head1 ASSUMPTIONS AND LIMITATIONS

This implementation is intentionally strict for the initial XEP-0114 phase:

=over 4

=item * outbound component profile only (C<jabber:component:accept>)

=item * no SASL or TLS negotiation in the component handshake flow

=item * shared secret must be supplied by caller code

=item * stanza send/dispatch is gated until component auth succeeds

=back

=head1 AUTHOR

Tom Molesworth <tom\@perlsite.co.uk>

=head1 LICENSE

Copyright Tom Molesworth 2010-2026. Licensed under the same terms as Perl itself.
