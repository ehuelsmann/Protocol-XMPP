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
	sub invoke_event { shift }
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
require_ok('Protocol::XMPP::Component::Element::Stream');

sub new_test_stream {
	my (%args) = @_;
	return bless {
		future_factory => sub { Future->new },
		write_buffer => [],
		%args,
	}, 'Protocol::XMPP::Component::Stream';
}

my $stream_id = 'abc123';
my $secret = 'shared-secret';
my $stream = new_test_stream(
	remote_stream_id => $stream_id,
);

my $auth_f = $stream->authenticate(secret => $secret);
ok(!$auth_f->is_ready, 'auth future is pending until handshake response is received');

my ($pending_xml) = @{$stream->{write_buffer}->[0]};
is(
	$pending_xml,
	'<handshake>' . sha1_hex($stream_id . $secret) . '</handshake>',
	'authenticate sends handshake digest using sha1(stream_id + secret)'
);

my $inbound = Protocol::XMPP::Component::Element::Handshake->new(
	stream => $stream,
	element => { Name => 'handshake', Attributes => {} },
);
$inbound->end_element({ Name => 'handshake' });
ok($auth_f->is_done, 'inbound handshake response resolves auth future');

my $missing_id = new_test_stream(
	component_stream_id_error => 'component stream is missing id attribute; handshake authentication is blocked',
);
my $missing_id_f = $missing_id->authenticate(secret => $secret);
ok($missing_id_f->is_failed, 'authenticate fails when remote stream id is missing');
like(
	($missing_id_f->failure)[0],
	qr/component stream is missing id attribute; handshake authentication is blocked/,
	'missing stream id failure preserves the captured auth-blocking message'
);

my $missing_secret = new_test_stream(remote_stream_id => $stream_id);
my $missing_secret_f = $missing_secret->authenticate();
ok($missing_secret_f->is_failed, 'authenticate fails when shared secret is missing');
like(($missing_secret_f->failure)[0], qr/shared secret is missing/, 'missing secret failure is actionable');

my $stream_error = new_test_stream(remote_stream_id => $stream_id);
my $stream_error_f = $stream_error->authenticate(secret => $secret);
$stream_error->on_data(q{<stream:error><not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>});
ok($stream_error_f->is_failed, 'stream error payload fails auth future');
like(($stream_error_f->failure)[0], qr/component auth failed: not-authorized/, 'stream error failure includes the remote error condition');

my $stream_close = new_test_stream(remote_stream_id => $stream_id);
my $stream_close_f = $stream_close->authenticate(secret => $secret);
my $stream_end = Protocol::XMPP::Component::Element::Stream->new(
	stream => $stream_close,
	element => { Name => 'stream:stream', Attributes => {} },
);
$stream_end->end_element({ Name => 'stream:stream' });
ok($stream_close_f->is_failed, 'stream close fails auth future when awaiting handshake response');
like(($stream_close_f->failure)[0], qr/stream closed before handshake response/, 'stream close failure is actionable');

done_testing;
