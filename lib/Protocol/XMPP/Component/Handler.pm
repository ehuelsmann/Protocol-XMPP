package Protocol::XMPP::Component::Handler;

use strict;
use warnings;
use parent qw(Protocol::XMPP::Handler);
use Protocol::XMPP::Component::Element::Handshake ();
use Protocol::XMPP::Component::Element::Stream ();

sub class_from_element {
	my $self = shift;
	my ($name) = @_;

	if($self->{stack} && $self->{stack}[-1]) {
		my $local = $self->{stack}[-1]->class_from_element($name);
		return $local if $local;
	}

	return 'Protocol::XMPP::Component::Element::Handshake' if(($name || '') eq 'handshake');
	return 'Protocol::XMPP::Component::Element::Stream' if(($name || '') eq 'stream:stream');

	return $self->SUPER::class_from_element($name);
}

1;

__END__

=head1 AUTHOR

Tom Molesworth <tom@perlsite.co.uk>

=head1 LICENSE

Copyright Tom Molesworth 2010-2026. Licensed under the same terms as Perl itself.
