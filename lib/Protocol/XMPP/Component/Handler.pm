package Protocol::XMPP::Component::Handler;

use strict;
use warnings;
use parent qw(Protocol::XMPP::Handler);
use Protocol::XMPP::Component::Element::Handshake ();
use Protocol::XMPP::Component::Element::Stream ();

# Profile keyed map keeps accept behavior explicit while allowing additive profiles.
my %PROFILE_ELEMENT_CLASS = (
	accept => {
		handshake => 'Protocol::XMPP::Component::Element::Handshake',
		'stream:stream' => 'Protocol::XMPP::Component::Element::Stream',
	},
	connect => {
		handshake => 'Protocol::XMPP::Component::Element::Handshake',
		'stream:stream' => 'Protocol::XMPP::Component::Element::Stream',
	},
);

sub _component_profile {
	my $self = shift;
	my $stream = $self->{stream};
	return 'accept' unless $stream && $stream->can('component_profile');
	my $profile = $stream->component_profile;
	return (defined($profile) && length($profile)) ? $profile : 'accept';
}

sub _class_from_component_profile {
	my $self = shift;
	my ($profile, $name) = @_;
	my $map = $PROFILE_ELEMENT_CLASS{$profile} || {};
	return $map->{$name || ''} || '';
}

sub class_from_element {
	my $self = shift;
	my ($name) = @_;

	if($self->{stack} && $self->{stack}[-1]) {
		my $local = $self->{stack}[-1]->class_from_element($name);
		return $local if $local;
	}

	my $profile = $self->_component_profile;
	my $class = $self->_class_from_component_profile($profile, $name);
	return $class if $class;

	return $self->SUPER::class_from_element($name);
}

1;

__END__

=head1 AUTHOR

Tom Molesworth <tom@perlsite.co.uk>

=head1 LICENSE

Copyright Tom Molesworth 2010-2026. Licensed under the same terms as Perl itself.
