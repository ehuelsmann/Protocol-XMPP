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
		$f->done;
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
	sub dispatch_event {
		my $self = shift;
		my ($name, @args) = @_;
		push @{$self->{events}}, [ $name, @args ];
		return $self;
	}
	sub invoke_event {
		my $self = shift;
		my ($name, @args) = @_;
		push @{$self->{events}}, [ $name, @args ];
		return $self;
	}
	sub on_data { shift }
	sub debug { shift }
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
	sub pending_iq {
		my ($self, $id, $f) = @_;
		$self->{pending_iq}{$id} = $f;
		return $self;
	}
	sub iq_complete {
		my ($self, $id, $iq) = @_;
		die "IQ request $id not found" unless exists $self->{pending_iq}{$id};
		$self->{pending_iq}{$id}->done($iq);
		return $self;
	}
	1;

	package Protocol::XMPP::ElementBase;
	sub new {
		my $class = shift;
		return bless { @_ }, $class;
	}
	sub stream { shift->{stream} }
	sub attributes {
		my $self = shift;
		my $attrs = $self->{element}{Attributes} || {};
		return { map { $_->{LocalName} => $_->{Value} } values %$attrs };
	}
	1;

	package Protocol::XMPP::Element::Message;
	sub new {
		my $class = shift;
		return bless { @_ }, $class;
	}
	sub stream { shift->{stream} }
	sub end_element {
		my $self = shift;
		$self->stream->dispatch_event('message', $self->attributes->{from});
		return $self;
	}
	sub attributes {
		my $self = shift;
		my $attrs = $self->{element}{Attributes} || {};
		return { map { $_->{LocalName} => $_->{Value} } values %$attrs };
	}
	1;

	package Protocol::XMPP::Element::Presence;
	sub new {
		my $class = shift;
		return bless { @_ }, $class;
	}
	sub stream { shift->{stream} }
	sub end_element {
		my $self = shift;
		$self->stream->dispatch_event('presence', $self->attributes->{from});
		return $self;
	}
	sub attributes {
		my $self = shift;
		my $attrs = $self->{element}{Attributes} || {};
		return { map { $_->{LocalName} => $_->{Value} } values %$attrs };
	}
	1;

	package Protocol::XMPP::Element::IQ;
	sub new {
		my $class = shift;
		return bless { @_ }, $class;
	}
	sub stream { shift->{stream} }
	sub end_element {
		my $self = shift;
		my $id = $self->attributes->{id};
		$self->stream->iq_complete($id => $self);
		return $self;
	}
	sub attributes {
		my $self = shift;
		my $attrs = $self->{element}{Attributes} || {};
		return { map { $_->{LocalName} => $_->{Value} } values %$attrs };
	}
	1;
}

require_ok('Protocol::XMPP::Component::Stream');
require_ok('Protocol::XMPP::Component::Element::Handshake');

sub new_test_stream {
	my (%args) = @_;
	return bless {
		future_factory => sub { Future->new },
		write_buffer => [],
		events => [],
		%args,
	}, 'Protocol::XMPP::Component::Stream';
}

my $pre_auth = new_test_stream(remote_stream_id => 'abc123');
my $pre_auth_send = $pre_auth->write_xml([
	'message',
	to => 'alice@example.test',
	_content => [ [ 'body', _content => 'hello before auth' ] ],
]);
ok($pre_auth_send->is_failed, 'message stanza send is rejected before component authentication');
like(($pre_auth_send->failure)[0], qr/component stanza rejected: authenticate first/, 'pre-auth send failure explains how to recover');
is(scalar @{$pre_auth->{write_buffer}}, 0, 'pre-auth stanza send does not queue outbound writes');

my $pre_auth_message = Protocol::XMPP::Element::Message->new(
	stream => $pre_auth,
	element => {
		Name => 'message',
		Attributes => {
			from => { LocalName => 'from', Value => 'alice@example.test' },
		},
	},
);
$pre_auth_message->end_element({ Name => 'message' });
is(
	scalar(grep { $_->[0] eq 'message' } @{$pre_auth->{events}}),
	0,
	'inbound message dispatch is ignored until component authentication succeeds'
);

my $ready = new_test_stream(remote_stream_id => 'abc123');
my $ready_auth = $ready->authenticate(secret => 'shared-secret');
my $handshake = Protocol::XMPP::Component::Element::Handshake->new(
	stream => $ready,
	element => { Name => 'handshake', Attributes => {} },
);
$handshake->end_element({ Name => 'handshake' });
ok($ready_auth->is_done, 'component auth succeeds for stanza behavior checks');

my $message_send = $ready->write_xml([
	'message',
	to => 'bob@example.test',
	_content => [ [ 'body', _content => 'hello after auth' ] ],
]);
ok($message_send->is_done, 'message stanza helper path can send after component authentication');

my $presence_send = $ready->write_xml([
	'presence',
	to => 'bob@example.test',
	_content => [ [ 'status', _content => 'online' ] ],
]);
ok($presence_send->is_done, 'presence stanza helper path can send after component authentication');

my $iq_send = $ready->write_xml([
	'iq',
	id => 'iq-request-1',
	type => 'get',
]);
ok($iq_send->is_done, 'iq stanza helper path can send after component authentication');

is(scalar @{$ready->{write_buffer}}, 4, 'handshake plus message, presence, and iq writes are queued after auth');
like($ready->{write_buffer}[1][0], qr{^<message\b}, 'queued post-auth message stanza keeps expected shape');
like($ready->{write_buffer}[2][0], qr{^<presence\b}, 'queued post-auth presence stanza keeps expected shape');
like($ready->{write_buffer}[3][0], qr{^<iq\b}, 'queued post-auth iq stanza keeps expected shape');

my $ready_message = Protocol::XMPP::Element::Message->new(
	stream => $ready,
	element => {
		Name => 'message',
		Attributes => {
			from => { LocalName => 'from', Value => 'alice@example.test' },
		},
	},
);
$ready_message->end_element({ Name => 'message' });

my $ready_presence = Protocol::XMPP::Element::Presence->new(
	stream => $ready,
	element => {
		Name => 'presence',
		Attributes => {
			from => { LocalName => 'from', Value => 'alice@example.test' },
		},
	},
);
$ready_presence->end_element({ Name => 'presence' });

is(
	scalar(grep { $_->[0] eq 'message' } @{$ready->{events}}),
	1,
	'inbound message dispatch works after component authentication'
);
is(
	scalar(grep { $_->[0] eq 'presence' } @{$ready->{events}}),
	1,
	'inbound presence dispatch works after component authentication'
);

my $iq_done = $ready->new_future;
$ready->pending_iq('iq-result-1', $iq_done);
my $iq_result = Protocol::XMPP::Element::IQ->new(
	stream => $ready,
	element => {
		Name => 'iq',
		Attributes => {
			id => { LocalName => 'id', Value => 'iq-result-1' },
		},
	},
);
$iq_result->end_element({ Name => 'iq' });
ok($iq_done->is_done, 'iq completion helper remains functional after component authentication');

done_testing;
