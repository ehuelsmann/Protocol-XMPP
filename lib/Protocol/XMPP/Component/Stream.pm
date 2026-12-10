package Protocol::XMPP::Component::Stream;

use strict;
use warnings;
use parent -norequire, qw(Protocol::XMPP::Stream);

use Digest::SHA qw(sha1_hex);
use XML::SAX ();
use Protocol::XMPP::Component::Handler;

use constant PROFILE_ACCEPT => 'accept';
use constant PROFILE_CONNECT => 'connect';

my %COMPONENT_PROFILE_NAMESPACE = (
        PROFILE_ACCEPT() => 'jabber:component:accept',
        PROFILE_CONNECT() => 'jabber:component:connect',
);

my %COMPONENT_PROFILE_AUTH_HOOK = (
        PROFILE_ACCEPT() => {
                authenticate => '_authenticate_accept',
                auth_succeeded => '_component_auth_succeeded_accept',
                auth_stream_error => '_component_auth_stream_error_accept',
                auth_remote_closed => '_component_auth_remote_closed_accept',
        },
        PROFILE_CONNECT() => {
                authenticate => '_authenticate_connect',
                auth_succeeded => '_component_auth_succeeded_connect',
                auth_stream_error => '_component_auth_stream_error_connect',
                auth_remote_closed => '_component_auth_remote_closed_connect',
        },
);

sub component_profile_table {
        return { %COMPONENT_PROFILE_NAMESPACE };
}

sub component_auth_hook_table {
        return {
                map {
                        $_ => { %{$COMPONENT_PROFILE_AUTH_HOOK{$_}} }
                } keys %COMPONENT_PROFILE_AUTH_HOOK
        };
}

sub component_profile_namespace {
        my $self = shift;
        my ($profile) = @_;
        return unless defined $profile;
        return $COMPONENT_PROFILE_NAMESPACE{$profile};
}

sub component_profile {
        my $self = shift;
        if(@_) {
                $self->{component_profile} = shift;
                delete $self->{component_namespace};
                return $self;
        }

        return $self->{component_profile}
                if defined($self->{component_profile}) && length($self->{component_profile});
        return PROFILE_ACCEPT;
}

sub component_namespace {
        my $self = shift;
        if(@_) {
                $self->{component_namespace} = shift;
                return $self;
        }

        return $self->{component_namespace}
                if defined($self->{component_namespace}) && length($self->{component_namespace});

        my $profile = $self->component_profile;
        return $self->component_profile_namespace($profile);
}

sub domain { shift->{domain} }

sub _validated_domain {
        my $self = shift;
        my $domain = $self->domain;
        die "component domain is required\n" unless defined($domain) && $domain =~ /\S/;
        die "component domain contains invalid characters\n" if $domain =~ /['\"<>\s]/;
        return $domain;
}

sub _validated_preamble_profile_namespace {
        my $self = shift;
        my ($profile) = ($self->component_profile);
        my $namespace = $self->component_profile_namespace($profile);
        die "component profile '$profile' is not supported\n"
                unless defined($namespace) && length($namespace);
        return $namespace;
}

sub _component_auth_hook_method {
        my $self = shift;
        my ($hook) = @_;
        my $profile = $self->component_profile;
        my $method = ($COMPONENT_PROFILE_AUTH_HOOK{$profile} || {})->{$hook || ''};
        return ($profile, $method);
}

sub preamble {
        my $self = shift;
        my $domain = $self->_validated_domain;
        my $namespace = $self->_validated_preamble_profile_namespace;

        return [
                qq{<?xml version='1.0' ?>},
                $self->_ref_to_xml([
                        'stream:stream',
                        to => $domain,
                        xmlns => $namespace,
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
        $self->{component_profile} = $self->component_profile;
        $self->{component_namespace} = $self->component_namespace;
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

        my ($profile, $method) = $self->_component_auth_hook_method('authenticate');
        return $self->_failed_future(
                "component auth failed: profile '$profile' does not support authentication"
        ) unless defined($method) && length($method) && $self->can($method);

        return $self->$method(%args);
}

sub _authenticate_accept {
        my $self = shift;
        my %args = @_;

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

sub _authenticate_connect {
        my $self = shift;
        my %args = @_;
        return $self->_authenticate_accept(%args);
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
        my ($profile, $method) = $self->_component_auth_hook_method('auth_succeeded');
        if(defined($method) && length($method) && $self->can($method)) {
                return $self->$method(@_);
        }
        return $self unless $self->_component_auth_pending;
        return $self->_component_auth_failed(
                "component auth failed: profile '$profile' does not support handshake-success handling"
        );
}

sub _component_auth_succeeded_accept {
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

sub _component_auth_succeeded_connect {
        my $self = shift;
        return $self->_component_auth_succeeded_accept(@_);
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
        my ($profile, $method) = $self->_component_auth_hook_method('auth_stream_error');
        if(defined($method) && length($method) && $self->can($method)) {
                return $self->$method($condition);
        }
        return $self unless $self->_component_auth_pending;
        return $self->_component_auth_failed(
                "component auth failed: profile '$profile' does not support stream-error handling"
        );
}

sub _component_auth_stream_error_accept {
        my $self = shift;
        my ($condition) = @_;
        return $self unless $self->_component_auth_pending;
        $condition = defined($condition) && length($condition) ? $condition : 'stream-error';
        $self->_component_auth_failed('component auth failed: ' . $condition);
}

sub _component_auth_stream_error_connect {
        my $self = shift;
        return $self->_component_auth_stream_error_accept(@_);
}

sub _component_auth_remote_closed {
        my $self = shift;
        my ($profile, $method) = $self->_component_auth_hook_method('auth_remote_closed');
        if(defined($method) && length($method) && $self->can($method)) {
                return $self->$method(@_);
        }
        return $self unless $self->_component_auth_pending;
        return $self->_component_auth_failed(
                "component auth failed: profile '$profile' does not support remote-close handling"
        );
}

sub _component_auth_remote_closed_accept {
        my $self = shift;
        return $self unless $self->_component_auth_pending;
        $self->_component_auth_failed(
                'component auth failed: stream closed before handshake response'
        );
}

sub _component_auth_remote_closed_connect {
        my $self = shift;
        return $self->_component_auth_remote_closed_accept(@_);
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

 my  = Protocol::XMPP::Component::Stream->new(
     hostname => '127.0.0.1',
     domain => 'weather.example.test',
     secret => 'shared-secret',
     component_profile => 'connect', # optional; defaults to 'accept'
     on_queued_write => sub {
         # pull queued frames with ->extract_write and send to socket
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
XEP-0114 external components (C<jabber:component:accept> and C<jabber:component:connect>). It reuses the base
stream queueing and stanza helpers, while replacing client SASL login with the
component handshake flow.

=head1 METHODS

=head2 preamble

Returns the XML declaration and opening C<stream:stream> for the component
profile. Supported profiles resolve via the canonical profile namespace table; unsupported profiles fail with an explicit error.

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

Authentication dispatch is profile-hooked internally so new component profiles
can add mechanics without changing the public C<authenticate> entry point.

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

=item * outbound component profiles C<accept> and C<connect>

=item * no SASL or TLS negotiation in the component handshake flow (XEP-0114 does not specify these)

=item * shared secret must be supplied by caller code

=item * stanza send/dispatch is gated until component auth succeeds

=back

=head1 AUTHOR

Tom Molesworth <tom\@perlsite.co.uk>

=head1 LICENSE

Copyright Tom Molesworth 2010-2026. Licensed under the same terms as Perl itself.
