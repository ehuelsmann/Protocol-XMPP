package Protocol::XMPP::Component::Element::Stream;

use strict;
use warnings;
use parent -norequire, qw(Protocol::XMPP::Element::Stream);

sub new {
	my $class = shift;
	my $self = $class->SUPER::new(@_);
	my $stream = $self->{stream};
	my $id = $self->_stream_id_from_attributes;

	if(defined $id && length $id) {
		$stream->{remote_stream_id} = $id;
		delete $stream->{component_stream_id_error};
	} else {
		delete $stream->{remote_stream_id};
		$stream->{component_stream_id_error} =
			'component stream is missing id attribute; '
			. 'handshake authentication is blocked';
	}

	return $self;
}

sub end_element {
	my $self = shift;
	$self->SUPER::end_element(@_);
	my $stream = $self->stream;
	$stream->_component_auth_remote_closed
		if $stream->can('_component_auth_remote_closed');
	return $self;
}

sub _stream_id_from_attributes {
	my $self = shift;
	my $attributes = $self->{element}{Attributes} || {};
	my ($id) = map { $_->{Value} }
		grep { ($_->{LocalName} || '') eq 'id' }
		values %$attributes;
	return $id;
}

1;

__END__

=head1 AUTHOR

Tom Molesworth <tom@perlsite.co.uk>

=head1 LICENSE

Copyright Tom Molesworth 2010-2026. Licensed under the same terms as Perl itself.
