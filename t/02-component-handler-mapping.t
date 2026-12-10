use strict;
use warnings;

use Test::More;

{
	package Local::ProfileStream;
	
	sub new {
		my $class = shift;
		my (%args) = @_;
		return bless \%args, $class;
	}
	
	sub component_profile {
		my $self = shift;
		return $self->{component_profile};
	}
}

require_ok('Protocol::XMPP::Component::Handler');

my $handler = Protocol::XMPP::Component::Handler->new;

is(
	$handler->class_from_element('stream:stream'),
	'Protocol::XMPP::Component::Element::Stream',
	'component stream is mapped to component stream element class'
);

is(
	$handler->class_from_element('handshake'),
	'Protocol::XMPP::Component::Element::Handshake',
	'component handshake is mapped to component handshake element class'
);

my $accept_profile_handler = Protocol::XMPP::Component::Handler->new(
	stream => Local::ProfileStream->new(component_profile => 'accept'),
);

is(
	$accept_profile_handler->class_from_element('handshake'),
	'Protocol::XMPP::Component::Element::Handshake',
	'accept profile keeps component handshake mapping'
);

my $connect_profile_handler = Protocol::XMPP::Component::Handler->new(
	stream => Local::ProfileStream->new(component_profile => 'connect'),
);

is(
	$connect_profile_handler->class_from_element('handshake'),
	'Protocol::XMPP::Component::Element::Handshake',
	'connect profile maps handshake explicitly for experimental auth flow'
);

is(
	$connect_profile_handler->class_from_element('stream:stream'),
	'Protocol::XMPP::Component::Element::Stream',
	'connect profile maps stream:stream explicitly for experimental auth flow'
);

{
	no warnings qw(redefine once);
	local *Protocol::XMPP::Handler::class_from_element = sub {
		my ($self, $name) = @_;
		return "parent-fallback:$name";
	};

	my $future_profile_handler = Protocol::XMPP::Component::Handler->new(
		stream => Local::ProfileStream->new(component_profile => 'future-profile'),
	);

	is(
		$future_profile_handler->class_from_element('handshake'),
		'parent-fallback:handshake',
		'non-mapped profiles still defer handshake mapping to parent handler implementation'
	);

	is(
		$future_profile_handler->class_from_element('stream:stream'),
		'parent-fallback:stream:stream',
		'non-mapped profiles still defer stream mapping to parent handler implementation'
	);

	is(
		$handler->class_from_element('message'),
		'parent-fallback:message',
		'client stanza mapping falls back to parent handler implementation'
	);

	is(
		$handler->class_from_element('mechanisms'),
		'parent-fallback:mechanisms',
		'client-only auth element mapping falls back to parent handler implementation'
	);
}

is(
	$handler->class_from_element('definitely-not-an-element'),
	'',
	'unknown elements remain unmapped'
);

done_testing;
