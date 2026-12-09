package Protocol::XMPP::Component::Element::Handshake;

use strict;
use warnings;
use parent -norequire, qw(Protocol::XMPP::ElementBase);

sub end_element {
	my $self = shift;
	$self->stream->_component_auth_succeeded if $self->stream->can('_component_auth_succeeded');
	return $self;
}

1;

__END__

=head1 AUTHOR

Tom Molesworth <tom@perlsite.co.uk>

=head1 LICENSE

Copyright Tom Molesworth 2010-2026. Licensed under the same terms as Perl itself.
