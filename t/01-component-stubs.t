use strict;
use warnings;

use Test::More;

require_ok('Digest::SHA');
Digest::SHA->import(qw(sha1_hex));

require_ok('Protocol::XMPP::Component::Stream');
require_ok('Protocol::XMPP::Component::Handler');
require_ok('Protocol::XMPP::Component::Element::Stream');
require_ok('Protocol::XMPP::Component::Element::Handshake');

done_testing;
