use strict;
use warnings;

use Test::More;

BEGIN {
	# Keep test isolated from optional runtime dependencies in the full client stack.
	package Protocol::XMPP::Element::Stream;
	sub new {
		my $class = shift;
		my %args = @_;
		my $self = bless \%args, $class;
		$args{stream}->remote_opened->done;
		return $self;
	}
	1;
}

require_ok('Protocol::XMPP::Component::Element::Stream');

{
	package Local::FutureStub;
	sub new { bless { done => 0 }, shift }
	sub done {
		my $self = shift;
		$self->{done} = 1;
		return $self;
	}
	sub is_done { shift->{done} }
}

{
	package Local::ComponentStreamStub;
	sub new {
		my $class = shift;
		return bless {
			remote_opened => Local::FutureStub->new,
			@_,
		}, $class;
	}
	sub remote_opened { shift->{remote_opened} }
}

my $with_id = Local::ComponentStreamStub->new;
Protocol::XMPP::Component::Element::Stream->new(
	stream => $with_id,
	element => {
		Name => 'stream:stream',
		Attributes => {
			id => {
				LocalName => 'id',
				Value => 'abc123',
			},
		},
	},
);

is($with_id->{remote_stream_id}, 'abc123', 'stream id is captured from incoming component stream open');
ok(!exists $with_id->{component_stream_id_error}, 'no auth-blocking error is recorded when stream id is present');
ok($with_id->remote_opened->is_done, 'remote_opened future is completed for stream open');

my $without_id = Local::ComponentStreamStub->new;
Protocol::XMPP::Component::Element::Stream->new(
	stream => $without_id,
	element => {
		Name => 'stream:stream',
		Attributes => {},
	},
);

ok(!defined $without_id->{remote_stream_id}, 'missing id does not set remote_stream_id');
is(
	$without_id->{component_stream_id_error},
	'component stream is missing id attribute; handshake authentication is blocked',
	'missing id records a clear auth-blocking failure message'
);
ok($without_id->remote_opened->is_done, 'remote_opened still completes even when id is missing');

done_testing;
