package Local::ComponentProfileFixtures;

use strict;
use warnings;

use Exporter qw(import);

our @EXPORT_OK = qw(
	component_profile_fixtures
	unsupported_profile_fixtures
);

sub component_profile_fixtures {
	return {
		accept => {
			constant => 'PROFILE_ACCEPT',
			namespace => 'jabber:component:accept',
			preamble => {
				supported => 1,
			},
			auth => {
				supported => 1,
				authenticate_hook => '_authenticate_accept',
				lifecycle => {
					success_events => [ qw(component_ready login_success) ],
					stream_error_condition => qr/component auth failed: not-authorized/,
					stream_error_default => qr/component auth failed: stream-error/,
					remote_closed => qr/component auth failed: stream closed before handshake response/,
				},
			},
			elements => {
				handshake => 'Protocol::XMPP::Component::Element::Handshake',
				'stream:stream' => 'Protocol::XMPP::Component::Element::Stream',
			},
		},
		connect => {
			constant => 'PROFILE_CONNECT',
			namespace => 'jabber:component:connect',
			preamble => {
				supported => 1,
			},
			auth => {
				supported => 1,
				authenticate_hook => '_authenticate_connect',
				lifecycle => {
					success_events => [ qw(component_ready login_success) ],
					stream_error_condition => qr/component auth failed: not-authorized/,
					stream_error_default => qr/component auth failed: stream-error/,
					remote_closed => qr/component auth failed: stream closed before handshake response/,
				},
			},
			elements => {
				handshake => 'Protocol::XMPP::Component::Element::Handshake',
				'stream:stream' => 'Protocol::XMPP::Component::Element::Stream',
			},
		},
	};
}

sub unsupported_profile_fixtures {
	return {
		'invalid-profile' => {
			preamble => {
				error => qr/component profile 'invalid-profile' is not supported/,
			},
			auth => {
				error => qr/component auth failed: profile 'invalid-profile' does not support authentication/,
			},
		},
	};
}

1;
