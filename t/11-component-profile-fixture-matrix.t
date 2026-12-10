use strict;
use warnings;

use Test::More;
use Future;
use FindBin;
use lib "$FindBin::Bin/lib";
use Local::ComponentProfileFixtures qw(component_profile_fixtures unsupported_profile_fixtures);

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
require_ok('Protocol::XMPP::Component::Handler');

sub new_test_stream {
	my (%args) = @_;
	return bless {
		future_factory => sub { Future->new },
		write_buffer => [],
		events => [],
		%args,
	}, 'Protocol::XMPP::Component::Stream';
}

my $fixtures = component_profile_fixtures();
my $unsupported = unsupported_profile_fixtures();

for my $profile (sort keys %$fixtures) {
	my $fixture = $fixtures->{$profile};

	my $base_args = {
		hostname => 'router.example',
		domain => 'component.example',
		remote_stream_id => 'abc123',
		component_profile => $profile,
	};

	is(
		Protocol::XMPP::Component::Stream->component_profile_namespace($profile),
		$fixture->{namespace},
		"namespace table resolves $profile"
	);

	my $stream = new_test_stream(%$base_args);

	my $preamble_ok = eval { $stream->preamble; 1 };
	if($fixture->{preamble}{supported}) {
		ok($preamble_ok, "$profile preamble support follows fixtures");
	} else {
		ok(!$preamble_ok, "$profile preamble rejection follows fixtures");
		like($@, $fixture->{preamble}{error}, "$profile preamble error matches fixtures");
	}

	my $auth_f = $stream->authenticate(secret => 'shared-secret');
	if($fixture->{auth}{supported}) {
		ok(!$auth_f->is_ready, "$profile auth support follows fixtures");
		my ($xml) = @{$stream->{write_buffer}[0]};
		like($xml, qr{\A<handshake>[0-9a-f]{40}</handshake>\z}, "$profile auth writes expected handshake digest");
	} else {
		ok($auth_f->is_failed, "$profile auth rejection follows fixtures");
		like(($auth_f->failure)[0], $fixture->{auth}{error}, "$profile auth error matches fixtures");
	}

	my $handler = Protocol::XMPP::Component::Handler->new(stream => $stream);
	for my $element (sort keys %{$fixture->{elements} || {}}) {
		is(
			$handler->class_from_element($element),
			$fixture->{elements}{$element},
			"$profile handler mapping for $element follows fixtures"
		);
	}

	my $lifecycle = $fixture->{auth}{lifecycle};
	if($fixture->{auth}{supported}) {
		ok(ref($lifecycle) eq 'HASH', "$profile fixture provides auth lifecycle expectations");
		ok($lifecycle->{success_events}, "$profile fixture defines success event expectations");
		ok($lifecycle->{stream_error_condition}, "$profile fixture defines stream-error condition expectations");
		ok($lifecycle->{stream_error_default}, "$profile fixture defines stream-error fallback expectations");
		ok($lifecycle->{remote_closed}, "$profile fixture defines remote-close expectations");
	}

	if($lifecycle && $lifecycle->{success_events}) {
		my $success_stream = new_test_stream(%$base_args);
		my $success_f = $success_stream->authenticate(secret => 'shared-secret');
		$success_stream->_component_auth_succeeded;
		ok($success_f->is_done, "$profile auth success hook resolves pending future");
		is_deeply(
			[ map { $_->[0] } @{$success_stream->{events}} ],
			$lifecycle->{success_events},
			"$profile auth success events follow fixtures"
		);
	}

	if($lifecycle && $lifecycle->{stream_error_condition}) {
		my $condition_stream = new_test_stream(%$base_args);
		my $condition_f = $condition_stream->authenticate(secret => 'shared-secret');
		$condition_stream->_component_auth_stream_error('not-authorized');
		ok($condition_f->is_failed, "$profile auth stream-error condition fails pending future");
		like(($condition_f->failure)[0], $lifecycle->{stream_error_condition}, "$profile auth stream-error condition message follows fixtures");
	}

	if($lifecycle && $lifecycle->{stream_error_default}) {
		my $default_stream = new_test_stream(%$base_args);
		my $default_f = $default_stream->authenticate(secret => 'shared-secret');
		$default_stream->_component_auth_stream_error;
		ok($default_f->is_failed, "$profile auth stream-error fallback fails pending future");
		like(($default_f->failure)[0], $lifecycle->{stream_error_default}, "$profile auth stream-error fallback message follows fixtures");
	}

	if($lifecycle && $lifecycle->{remote_closed}) {
		my $closed_stream = new_test_stream(%$base_args);
		my $closed_f = $closed_stream->authenticate(secret => 'shared-secret');
		$closed_stream->_component_auth_remote_closed;
		ok($closed_f->is_failed, "$profile auth remote-close fails pending future");
		like(($closed_f->failure)[0], $lifecycle->{remote_closed}, "$profile auth remote-close message follows fixtures");
	}
}

for my $profile (sort keys %$unsupported) {
	my $stream = new_test_stream(
		hostname => 'router.example',
		domain => 'component.example',
		remote_stream_id => 'abc123',
		component_profile => $profile,
	);

	my $fixture = $unsupported->{$profile};
	my $preamble_ok = eval { $stream->preamble; 1 };
	ok(!$preamble_ok, "$profile preamble fails predictably");
	like($@, $fixture->{preamble}{error}, "$profile preamble failure is explicit");

	my $auth_f = $stream->authenticate(secret => 'shared-secret');
	ok($auth_f->is_failed, "$profile auth fails predictably");
	like(($auth_f->failure)[0], $fixture->{auth}{error}, "$profile auth failure is explicit");
}

done_testing;
