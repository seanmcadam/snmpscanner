use strict;
use warnings;
use FindBin;
use File::Spec;
use File::Temp qw(tempdir);
use Test::More;

my $script = "$FindBin::Bin/../snmpscan.pl";

sub slurp {
    my ($path) = @_;
    open( my $fh, '<', $path ) or die "Unable to read $path: $!";
    local $/;
    my $content = <$fh>;
    close $fh;
    return defined $content ? $content : '';
}

sub run_cli {
    my (@args) = @_;
    my $dir     = tempdir( CLEANUP => 1 );
    my $stdoutf = File::Spec->catfile( $dir, 'stdout' );
    my $stderrf = File::Spec->catfile( $dir, 'stderr' );
    my $pid     = fork();
    die "fork failed: $!" unless defined $pid;
    if ( $pid == 0 ) {
        open( STDOUT, '>', $stdoutf ) or die $!;
        open( STDERR, '>', $stderrf ) or die $!;
        exec { $^X } $^X, $script, @args or die "exec failed: $!";
    }
    waitpid( $pid, 0 );
    my $status = $? >> 8;
    return ( $status, slurp($stdoutf), slurp($stderrf) );
}

{
    my ( $status, $stdout ) = run_cli('-h');
    is( $status, 0, '-h exits 0' );
    like( $stdout, qr/snmpscan\.pl \[options\]/, '-h prints usage header' );
    like( $stdout, qr/-C File of CIDRs to scan/, '-h documents -C' );
    like( $stdout, qr/-S File of SNMP Strings to use/, '-h documents -S' );
    like( $stdout, qr/-n Dry Run/, '-h documents -n' );
    like( $stdout, qr/-d Turn on DEBUG/, '-h documents -d' );
    like( $stdout, qr/-s Show community strings in cleartext/, '-h documents -s' );
    like( $stdout, qr/-t SNMP timeout in seconds/, '-h documents -t' );
    like( $stdout, qr/-r SNMP retries/, '-h documents -r' );
    like( $stdout, qr/-p Ping timeout in seconds/, '-h documents -p' );
    like( $stdout, qr/-P Skip ICMP ping/, '-h documents -P' );
    like( $stdout, qr/-j Worker concurrency/, '-h documents -j' );
    like( $stdout, qr/-m Minimum CIDR prefix length/, '-h documents -m' );
}

{
    my ( $status, $stdout ) = run_cli('-V');
    is( $status, 0, '-V exits 0' );
    like( $stdout, qr/^snmpscan\.pl: v0\.1\.0\n\z/, '-V prints the current version' );
}

{
    my ( $status, $stdout, $stderr ) = run_cli();
    isnt( $status, 0, 'missing -S exits non-zero' );
    like( $stderr, qr/Missing SNMP String input file/, 'missing -S is reported on stderr' );
    like( $stderr, qr/snmpscan\.pl \[options\]/, 'missing -S prints usage on stderr' );
    is( $stdout, '', 'missing -S writes nothing to stdout' );
}

{
    my ( $status, $stdout, $stderr ) = run_cli( '-S', 'communities.txt' );
    isnt( $status, 0, 'missing -C exits non-zero' );
    like( $stderr, qr/Missing CIDR Input file/, 'missing -C is reported on stderr' );
    is( $stdout, '', 'missing -C writes nothing to stdout' );
}

{
    my ( $status, $stdout, $stderr ) = run_cli('-Z');
    isnt( $status, 0, 'unknown option exits non-zero' );
    like( $stderr, qr/Unknown option: Z/, 'unknown option is reported by getopts' );
    like( $stderr, qr/Invalid option/, 'unknown option is treated as a usage error' );
    is( $stdout, '', 'unknown option writes nothing to stdout' );
}

{
    my $dir = tempdir( CLEANUP => 1 );
    my ( $status, $stdout, $stderr ) =
      run_cli( '-n', '-S', "$dir/missing-snmp", '-C', "$dir/missing-cidr" );
    isnt( $status, 0, 'missing input file is a fatal error' );
    like( $stderr, qr/Unable to open SNMP File/, 'missing community file dies on stderr' );
    is( $stdout, '', 'missing community file writes nothing to stdout' );
}

done_testing;
