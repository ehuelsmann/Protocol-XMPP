use strict;
use warnings;

use Test::More;
use Future;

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

sub new_test_stream {
	my (%args) = @_;
	return bless {
		future_factory => sub { Future->new },
		write_buffer => [],
		events => [],
		%args,
	}, 'Protocol::XMPP::Component::Stream';
}

my $hook_table = Protocol::XMPP::Component::Stream->component_auth_hook_table;
ok(ref($hook_table) eq 'HASH', 'component auth hook table accessor returns a hashref');
ok(exists $hook_table->{accept}, 'auth hook table contains accept profile hooks');
is(
	$hook_table->{accept}{authenticate},
	'_authenticate_accept',
	'accept auth hook table keeps explicit authenticate handler mapping'
);

ok(exists $hook_table->{connect}, 'auth hook table contains connect profile hooks');
is(
	$hook_table->{connect}{authenticate},
	'_authenticate_connect',
	'connect auth hook table declares explicit authenticate handler mapping'
);
is(
	$hook_table->{connect}{auth_succeeded},
	'_component_auth_succeeded_connect',
	'connect auth hook table declares explicit success handler mapping'
);
is(
	$hook_table->{connect}{auth_stream_error},
	'_component_auth_stream_error_connect',
	'connect auth hook table declares explicit stream-error handler mapping'
);
is(
	$hook_table->{connect}{auth_remote_closed},
	'_component_auth_remote_closed_connect',
	'connect auth hook table declares explicit remote-close handler mapping'
);

my $accept_stream = new_test_stream(
	remote_stream_id => 'abc123',
	component_profile => 'accept',
);
my $accept_f = $accept_stream->authenticate(secret => 'shared-secret');
ok(!$accept_f->is_ready, 'accept profile auth remains asynchronous while awaiting handshake response');
my ($accept_xml) = @{$accept_stream->{write_buffer}->[0]};
like($accept_xml, qr{\A<handshake>[0-9a-f]{40}</handshake>\z}, 'accept profile auth still writes a SHA-1 handshake digest');

my $connect_stream = new_test_stream(
	remote_stream_id => 'abc123',
	component_profile => 'connect',
);
my $connect_f = $connect_stream->authenticate(secret => 'shared-secret');
ok(!$connect_f->is_ready, 'connect auth is asynchronous without requiring experimental opt-in');
my ($connect_xml) = @{$connect_stream->{write_buffer}->[0]};
like($connect_xml, qr{\A<handshake>[0-9a-f]{40}</handshake>\z}, 'connect auth writes a SHA-1 handshake digest without opt-in');

$connect_stream->_component_auth_succeeded;
ok($connect_f->is_done, 'connect auth success hook resolves pending auth future');
is($connect_stream->{component_auth_state}, 'ready', 'connect auth success transitions auth state to ready');
is_deeply(
	[ map { $_->[0] } @{$connect_stream->{events}} ],
	[ qw(component_ready login_success) ],
	'connect auth success emits readiness and compatibility success events'
);

my $connect_stream_error = new_test_stream(
	remote_stream_id => 'abc123',
	component_profile => 'connect',
);
my $connect_stream_error_f = $connect_stream_error->authenticate(secret => 'shared-secret');
$connect_stream_error->_component_auth_stream_error('not-authorized');
ok($connect_stream_error_f->is_failed, 'connect stream-error hook fails pending auth future');
like(
	($connect_stream_error_f->failure)[0],
	qr/component auth failed: not-authorized/,
	'connect stream-error hook reports the upstream stream-error condition'
);

my $connect_stream_error_default = new_test_stream(
	remote_stream_id => 'abc123',
	component_profile => 'connect',
);
my $connect_stream_error_default_f = $connect_stream_error_default->authenticate(secret => 'shared-secret');
$connect_stream_error_default->_component_auth_stream_error;
ok($connect_stream_error_default_f->is_failed, 'connect stream-error hook fails pending auth future when condition is missing');
like(
	($connect_stream_error_default_f->failure)[0],
	qr/component auth failed: stream-error/,
	'connect stream-error hook uses stream-error fallback when condition is missing'
);

my $connect_remote_closed = new_test_stream(
	remote_stream_id => 'abc123',
	component_profile => 'connect',
);
my $connect_remote_closed_f = $connect_remote_closed->authenticate(secret => 'shared-secret');
$connect_remote_closed->_component_auth_remote_closed;
ok($connect_remote_closed_f->is_failed, 'connect remote-close hook fails pending auth future');
like(
	($connect_remote_closed_f->failure)[0],
	qr/component auth failed: stream closed before handshake response/,
	'connect remote-close hook uses the same actionable close message as accept'
);

my $invalid_stream = new_test_stream(
	remote_stream_id => 'abc123',
	component_profile => 'invalid-profile',
);
my $invalid_f = $invalid_stream->authenticate(secret => 'shared-secret');
ok($invalid_f->is_failed, 'unknown profile auth fails predictably');
like(
	($invalid_f->failure)[0],
	qr/component auth failed: profile 'invalid-profile' does not support authentication/,
	'unknown profile auth failure message is explicit'
);

done_testing;
