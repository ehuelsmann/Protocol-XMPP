use strict;
use warnings;

use Test::More;
use Future;
use Digest::SHA qw(sha1_hex);

BEGIN {
	# Keep test isolated from optional runtime dependencies in the full client stack.
	package Protocol::XMPP::Stream;
	sub new_future { shift->{future_factory}->() }
	sub queue_write {
		my $self = shift;
		my ($xml) = @_;
		my $f = $self->new_future;
		push @{$self->{write_buffer}}, [ $xml, $f ];
		return $f;
	}
	sub _ref_to_xml {
		my $self = shift;
		my ($ref) = @_;
		my ($element, %attr) = @$ref;
		my $unterm = delete $attr{_unterminated};
		my $content = delete $attr{_content};
		my $str = '<' . join(' ', $element, map { $_ . "='" . $attr{$_} . "'" } sort keys %attr);
		if(ref $content) {
			$str .= '>';
			$str .= $self->_ref_to_xml($_) foreach @$content;
			$str .= "</$element>" unless $unterm;
		} elsif(defined $content) {
			$str .= '>';
			$str .= $content;
			$str .= "</$element>" unless $unterm;
		} else {
			$str .= $unterm ? '>' : '/>';
		}
		return $str;
	}
	sub write_xml {
		my $self = shift;
		return $self->queue_write($self->_ref_to_xml(@_));
	}
	sub write_text {
		my $self = shift;
		$self->queue_write($_) for @_;
		return $self;
	}
	sub on_data { shift }
	sub is_authorised {
		my $self = shift;
		$self->{authorised} = shift if @_;
		return $self->{authorised};
	}
	sub is_loggedin {
		my $self = shift;
		$self->{loggedin} = shift if @_;
		return $self->{loggedin};
	}
	sub invoke_event {
		my $self = shift;
		my ($name, @args) = @_;
		push @{$self->{events}}, [ $name, @args ];
		return $self;
	}
	1;

	package Protocol::XMPP::ElementBase;
	sub new {
		my $class = shift;
		return bless { @_ }, $class;
	}
	sub stream { shift->{stream} }
	1;

	package Protocol::XMPP::Element::Stream;
	sub new {
		my $class = shift;
		return bless { @_ }, $class;
	}
	sub stream { shift->{stream} }
	sub end_element { shift }
	1;
}

require_ok('Protocol::XMPP::Component::Stream');
require_ok('Protocol::XMPP::Component::Element::Handshake');

sub slurp_file {
	my ($path) = @_;
	open my $fh, '<', $path or die "Unable to read $path: $!";
	local $/;
	return <$fh>;
}

sub new_test_stream {
	my (%args) = @_;
	return bless {
		future_factory => sub { Future->new },
		write_buffer => [],
		events => [],
		%args,
	}, 'Protocol::XMPP::Component::Stream';
}

my $stream = new_test_stream(
	domain => 'weather.example.test',
	secret => 'shared-secret',
	remote_stream_id => 'abc123',
);

my $preamble = $stream->preamble;
is(
	$preamble->[1],
	q{<stream:stream to='weather.example.test' version='1.0' xmlns='jabber:component:accept' xmlns:stream='http://etherx.jabber.org/streams'>},
	'documented preamble flow uses the component accept namespace and configured domain'
);

$stream->write_text(@$preamble);
is(scalar @{$stream->{write_buffer}}, 2, 'documented flow writes both XML declaration and stream preamble');

my $auth_f = $stream->authenticate;
ok(!$auth_f->is_ready, 'documented authenticate call returns a pending future before handshake response');

is(
	$stream->{write_buffer}[2][0],
	'<handshake>' . sha1_hex('abc123' . 'shared-secret') . '</handshake>',
	'documented authenticate flow emits the expected handshake digest'
);

my $handshake = Protocol::XMPP::Component::Element::Handshake->new(
	stream => $stream,
	element => { Name => 'handshake', Attributes => {} },
);
$handshake->end_element({ Name => 'handshake' });
ok($auth_f->is_done, 'documented handshake response flow completes auth future');

my $component_stream_doc = slurp_file('lib/Protocol/XMPP/Component/Stream.pm');
like($component_stream_doc, qr/=head1 SYNOPSIS/, 'component stream POD includes SYNOPSIS section');
like($component_stream_doc, qr/XEP-0114 external component stream support/, 'component stream POD describes XEP-0114 purpose');
like($component_stream_doc, qr/component_auth_failed/, 'component stream POD documents auth failure event');
like($component_stream_doc, qr/jabber:component:connect/, 'component stream POD documents connect namespace support');
like($component_stream_doc, qr/component_profile\s*=>\s*'connect'/, 'component stream POD includes connect profile usage example');

my $top_level_doc = slurp_file('lib/Protocol/XMPP.pm');
like($top_level_doc, qr/Protocol::XMPP::Component::Stream/, 'top-level POD includes component stream reference');
like($top_level_doc, qr/jabber:component:accept/, 'top-level POD documents accept namespace scope');
like($top_level_doc, qr/jabber:component:connect/, 'top-level POD documents connect namespace scope');
like($top_level_doc, qr/does not negotiate\s+SASL or TLS/, 'top-level POD documents baseline handshake limitations');

my $changes = slurp_file('Changes');
like($changes, qr/\{\{\$NEXT\}\}[\s\S]*XEP-0114 external component support/s, 'Changes tracks XEP-0114 component support under NEXT');
like($changes, qr/\{\{\$NEXT\}\}[\s\S]*Protocol::XMPP::Component::Stream POD/s, 'Changes tracks new component stream POD documentation under NEXT');
like($changes, qr/\{\{\$NEXT\}\}[\s\S]*connect profile baseline selectable without experimental mode/s, 'Changes tracks connect baseline mode finalization under NEXT');

done_testing;
