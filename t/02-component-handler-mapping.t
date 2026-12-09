use strict;
use warnings;

use Test::More;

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

{
	no warnings qw(redefine once);
	local *Protocol::XMPP::Handler::class_from_element = sub {
		my ($self, $name) = @_;
		return "parent-fallback:$name";
	};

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
