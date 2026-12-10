use strict;
use warnings;

use Test::More;

BEGIN {
	# Keep test self-contained when optional runtime deps are not installed.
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

my $default_stream = bless {
	hostname => 'router.example',
	domain => 'component.example',
}, 'Protocol::XMPP::Component::Stream';

my $default_preamble = $default_stream->preamble;
like(
	$default_preamble->[1],
	qr/xmlns='jabber:component:accept'/,
	'baseline preamble still defaults to the accept namespace'
);

my $have_accept_const = eval { Protocol::XMPP::Component::Stream::PROFILE_ACCEPT(); 1 };
ok($have_accept_const, 'PROFILE_ACCEPT constant is available');
is(
	eval { Protocol::XMPP::Component::Stream::PROFILE_ACCEPT() },
	'accept',
	'PROFILE_ACCEPT constant uses the canonical accept profile key'
);

my $have_connect_const = eval { Protocol::XMPP::Component::Stream::PROFILE_CONNECT(); 1 };
ok($have_connect_const, 'PROFILE_CONNECT constant is available');
is(
	eval { Protocol::XMPP::Component::Stream::PROFILE_CONNECT() },
	'connect',
	'PROFILE_CONNECT constant uses the canonical connect profile key'
);

my $accept_namespace = eval {
	Protocol::XMPP::Component::Stream->component_profile_namespace('accept')
};
is(
	$accept_namespace,
	'jabber:component:accept',
	'canonical profile table resolves accept to jabber:component:accept'
);

my $connect_namespace = eval {
	Protocol::XMPP::Component::Stream->component_profile_namespace('connect')
};
is(
	$connect_namespace,
	'jabber:component:connect',
	'canonical profile table resolves connect to jabber:component:connect'
);

my $profiled_default = bless {
	hostname => 'router.example',
	domain => 'component.example',
}, 'Protocol::XMPP::Component::Stream';
is(
	eval { $profiled_default->component_profile },
	'accept',
	'component_profile defaults to accept when omitted'
);
is(
	eval { $profiled_default->component_namespace },
	'jabber:component:accept',
	'component_namespace defaults to accept namespace when profile is omitted'
);

my $profiled_connect = bless {
	hostname => 'router.example',
	domain => 'component.example',
	component_profile => 'connect',
}, 'Protocol::XMPP::Component::Stream';
is(
	eval { $profiled_connect->component_namespace },
	'jabber:component:connect',
	'component_namespace resolves from explicit connect profile'
);

my $connect_ok = eval {
	$profiled_connect->preamble;
	1;
};
ok($connect_ok, 'connect profile preamble is available without experimental mode');
like(
	$profiled_connect->preamble->[1],
	qr/xmlns='jabber:component:connect'/,
	'connect profile preamble uses the connect namespace by default'
);

my $invalid_profile = bless {
	hostname => 'router.example',
	domain => 'component.example',
	component_profile => 'invalid-profile',
}, 'Protocol::XMPP::Component::Stream';
my $ok = eval {
	$invalid_profile->preamble;
	1;
};
ok(!$ok, 'invalid profile fails predictably rather than silently falling back');
like(
	$@,
	qr/component profile 'invalid-profile' is not supported/,
	'invalid profile failure message is explicit and actionable'
);

done_testing;
