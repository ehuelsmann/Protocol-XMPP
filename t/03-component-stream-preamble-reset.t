use strict;
use warnings;

use Test::More;

BEGIN {
	# Keep tests self-contained when optional runtime deps are not installed.
	package Protocol::XMPP::Stream;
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
	1;
}

require_ok('Protocol::XMPP::Component::Stream');

my $stream = bless {
	hostname => 'router.example',
	domain => 'component.example',
}, 'Protocol::XMPP::Component::Stream';

is(
	ref $stream->preamble,
	'ARRAY',
	'preamble returns an arrayref'
);

is_deeply(
	$stream->preamble,
	[
		qq{<?xml version='1.0' ?>},
		q{<stream:stream to='component.example' version='1.0' xmlns='jabber:component:accept' xmlns:stream='http://etherx.jabber.org/streams'>}
	],
	'component preamble uses jabber:component:accept and the configured domain'
);

{
	no warnings qw(redefine once);
	local *XML::SAX::ParserFactory::parser = sub {
		my ($class, %args) = @_;
		return bless { handler => $args{Handler} }, 'Local::ParserStub';
	};

	$stream->reset;
}

isa_ok(
	$stream->{handler},
	'Protocol::XMPP::Component::Handler',
	'reset creates a component handler instance'
);

my $missing_domain = bless {
	hostname => 'router.example',
}, 'Protocol::XMPP::Component::Stream';
my $ok = eval {
	$missing_domain->preamble;
	1;
};
ok(!$ok, 'missing domain fails predictably when generating preamble');
like($@, qr/component domain is required/, 'missing domain failure message is explicit');

my $invalid_domain = bless {
	hostname => 'router.example',
	domain => "bad'quote.example",
}, 'Protocol::XMPP::Component::Stream';
$ok = eval {
	$invalid_domain->preamble;
	1;
};
ok(!$ok, 'invalid domain fails predictably when generating preamble');
like($@, qr/component domain contains invalid characters/, 'invalid domain failure message is explicit');

done_testing;
