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
	sub is_authorised {
		my $self = shift;
		if(@_) {
			$self->{authorised} = shift;
			return $self;
		}
		return $self->{authorised};
	}
	sub is_loggedin {
		my $self = shift;
		if(@_) {
			$self->{loggedin} = shift;
			return $self;
		}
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
require_ok('Protocol::XMPP::Component::Element::Stream');

sub new_test_stream {
	my (%args) = @_;
	return bless {
		future_factory => sub { Future->new },
		write_buffer => [],
		events => [],
		%args,
	}, 'Protocol::XMPP::Component::Stream';
}

my $success = new_test_stream(remote_stream_id => 'abc123');
my $success_f = $success->authenticate(secret => 'shared-secret');

my $handshake = Protocol::XMPP::Component::Element::Handshake->new(
	stream => $success,
	element => { Name => 'handshake', Attributes => {} },
);
$handshake->end_element({ Name => 'handshake' });

ok($success_f->is_done, 'auth future is resolved on handshake success');
is($success->is_authorised, 1, 'auth success marks stream as authorised');
is($success->is_loggedin, 1, 'auth success marks stream as logged in');
is_deeply(
	[ map { $_->[0] } @{$success->{events}} ],
	[ qw(component_ready login_success) ],
	'auth success emits component_ready and compatibility login_success events'
);

# Repeat success callback to confirm state transition events are one-shot.
$handshake->end_element({ Name => 'handshake' });
is_deeply(
	[ map { $_->[0] } @{$success->{events}} ],
	[ qw(component_ready login_success) ],
	'repeated success signal does not emit duplicate events'
);

my $failure = new_test_stream(
	remote_stream_id => 'abc123',
	authorised => 1,
	loggedin => 1,
);
my $failure_f = $failure->authenticate(secret => 'shared-secret');
$failure->_component_auth_failed('component auth failed: not-authorized');

ok($failure_f->is_failed, 'auth future fails on authentication failure');
is($failure->is_authorised, 0, 'auth failure clears authorised state');
is($failure->is_loggedin, 0, 'auth failure clears logged in state');
is_deeply(
	[ map { $_->[0] } @{$failure->{events}} ],
	[ qw(component_auth_failed login_fail) ],
	'auth failure emits component_auth_failed and compatibility login_fail events'
);
is(
	$failure->{events}[0][1],
	'component auth failed: not-authorized',
	'component_auth_failed includes a useful failure message'
);
is(
	$failure->{events}[1][1],
	'component auth failed: not-authorized',
	'login_fail compatibility event includes the same failure message'
);

$failure->_component_auth_failed('component auth failed: forbidden');
is_deeply(
	[ map { $_->[0] } @{$failure->{events}} ],
	[ qw(component_auth_failed login_fail) ],
	'repeated auth failure does not emit duplicate events'
);

my $ready_then_close = new_test_stream(remote_stream_id => 'abc123');
my $ready_then_close_f = $ready_then_close->authenticate(secret => 'shared-secret');
my $ready_handshake = Protocol::XMPP::Component::Element::Handshake->new(
	stream => $ready_then_close,
	element => { Name => 'handshake', Attributes => {} },
);
$ready_handshake->end_element({ Name => 'handshake' });

my $stream_end = Protocol::XMPP::Component::Element::Stream->new(
	stream => $ready_then_close,
	element => { Name => 'stream:stream', Attributes => {} },
);
$stream_end->end_element({ Name => 'stream:stream' });

ok($ready_then_close_f->is_done, 'auth success future stays done after remote stream close');
is($ready_then_close->is_authorised, 1, 'remote close after success does not clear authorised state');
is($ready_then_close->is_loggedin, 1, 'remote close after success does not clear logged in state');
is_deeply(
	[ map { $_->[0] } @{$ready_then_close->{events}} ],
	[ qw(component_ready login_success) ],
	'remote close after success does not emit component auth failure events'
);

done_testing;
