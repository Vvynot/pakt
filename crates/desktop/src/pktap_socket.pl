use strict;
use warnings;
use IO::Socket::UNIX;
use Socket qw(SOCK_STREAM SOL_SOCKET SO_SNDBUF);
use IO::Select;
use Time::HiRes qw(time);

my $path = shift @ARGV;
my $d = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $path) or die 'data socket';
syswrite($d, 'D', 1) == 1 or die 'data handshake';
my $e = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $path) or die 'diagnostic socket';
syswrite($e, 'E', 1) == 1 or die 'diagnostic handshake';

my $deadline = time() + 10;
my $sel = IO::Select->new($d);
my $go = '';
while (1) {
    my $left = $deadline - time();
    last if $left <= 0;
    my @r = $sel->can_read($left);
    next unless @r;
    my $n = sysread($d, $go, 1);
    if (!defined $n) {
        next if $!{EINTR} || $!{EAGAIN} || $!{EWOULDBLOCK};
        die 'start handshake read failed';
    }
    die 'start canceled' if $n == 0;
    last;
}
$go eq 'G' or die 'start canceled or timed out';

# Best effort, on this one local stream only. A rejected request keeps
# the OS default. This does not change packet filtering or host settings.
setsockopt($d, SOL_SOCKET, SO_SNDBUF, pack('i', 4 * 1024 * 1024))
    or setsockopt($d, SOL_SOCKET, SO_SNDBUF, pack('i', 2 * 1024 * 1024));
open STDIN, '<&', $d or die 'stdin';
open STDOUT, '>&', $d or die 'stdout';
open STDERR, '>&', $e or die 'stderr';
close $d;
close $e;
