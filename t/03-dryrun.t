use strict;
use warnings;
use FindBin;
use File::Spec;
use File::Temp qw(tempdir);
use Test::More;

my $script = "$FindBin::Bin/../snmpscan.pl";

sub write_file {
    my ( $path, $content ) = @_;
    open( my $fh, '>', $path ) or die "Unable to write $path: $!";
    print {$fh} $content;
    close $fh;
}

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
    return ( $status, slurp($stdoutf) );
}

my $dir  = tempdir( CLEANUP => 1 );
my $snmp = "$dir/communities.txt";
my $cidr = "$dir/cidrs.txt";

write_file( $snmp, "public\nprivate\n" );
write_file( $cidr, "192.0.2.0/30\n192.0.2.1/32\nbad-line\n10.0.0.0/16\n" );

{
    my ( $status, $stdout ) = run_cli( '-n', '-S', $snmp, '-C', $cidr );
    is( $status, 0, 'dry run exits 0' );
    unlike( $stdout, qr/Open CIDR/, 'dry run no longer prints Open CIDR' );
    is( $stdout, '', 'quiet dry run writes nothing to stdout' );
}

{
    my ( $status, $stdout ) = run_cli( '-n', '-v', '-S', $snmp, '-C', $cidr );
    is( $status, 0, 'verbose dry run exits 0' );
    like( $stdout, qr/Adding SNMP String: '\*\*\*\*\*\*\*\*'/, 'verbose dry run redacts community strings by default' );
    unlike( $stdout, qr/Adding SNMP String: 'public'/, 'verbose dry run does not print the public community in cleartext' );
    unlike( $stdout, qr/Adding SNMP String: 'private'/, 'verbose dry run does not print the private community in cleartext' );
    like( $stdout, qr/BAD CIDR: 'bad-line', SKIPPING/, 'verbose dry run reports invalid CIDR lines' );
    like( $stdout, qr/BAD MASK: 16/, 'verbose dry run reports a rejected /16' );
    like( $stdout, qr/Using 4 IP Addresses/, 'overlapping blocks collapse to unique addresses' );
    unlike( $stdout, qr/Open CIDR/, 'verbose dry run does not print Open CIDR' );
}

{
    my ( $status, $stdout ) = run_cli( '-n', '-d', '-S', $snmp, '-C', $cidr );
    is( $status, 0, 'debug dry run exits 0' );
    like( $stdout, qr/^Open SNMP$/m, 'debug dry run still prints Open SNMP' );
    like( $stdout, qr/Adding CIDR Block: '192.0.2.0\/30'/, 'debug dry run lists accepted CIDR blocks' );
    like( $stdout, qr/\t192\.0\.2\.0/, 'debug dry run lists expanded addresses' );
    unlike( $stdout, qr/Open CIDR/, 'debug dry run does not print Open CIDR' );
}

{
    my ( $status, $stdout ) = run_cli( '-n', '-v', '-s', '-S', $snmp, '-C', $cidr );
    is( $status, 0, 'verbose dry run with -s exits 0' );
    like( $stdout, qr/Adding SNMP String: 'public'/, '-s shows the public community in cleartext' );
    like( $stdout, qr/Adding SNMP String: 'private'/, '-s shows each community string in cleartext' );
}

{
    my $crlf_snmp = "$dir/communities-crlf.txt";
    my $crlf_cidr = "$dir/cidrs-crlf.txt";
    write_file( $crlf_snmp, "  public  \r\n\r\n# ignored\r\nprivate\r\n" );
    write_file( $crlf_cidr, "  192.0.2.0/30  \r\n\r\n# lab range\r\n192.0.2.8/32 # host\r\nbad-line\r\n" );

    my ( $status, $stdout ) = run_cli( '-n', '-v', '-S', $crlf_snmp, '-C', $crlf_cidr );
    is( $status, 0, 'CRLF dry run exits 0' );
    like( $stdout, qr/Using 5 IP Addresses/, 'CRLF, comments, and whitespace still expand unique addresses' );
    unlike( $stdout, qr/BAD CIDR: '192.0.2.0\/30/, 'trimmed CRLF CIDR lines are accepted' );
}

{
    my $dir2     = tempdir( CLEANUP => 1 );
    my $stdoutf  = File::Spec->catfile( $dir2, 'stdout' );
    my $stderrf  = File::Spec->catfile( $dir2, 'stderr' );
    my $pid      = fork();
    die "fork failed: $!" unless defined $pid;
    if ( $pid == 0 ) {
        open( STDOUT, '>', $stdoutf ) or die $!;
        open( STDERR, '>', $stderrf ) or die $!;
        exec { $^X } $^X, $script, '-n', '-S', $snmp, '-C', $cidr or die "exec failed: $!";
    }
    waitpid( $pid, 0 );
    my $stderr = slurp($stderrf);
    is( $? >> 8, 0, 'quiet dry run still exits 0 while checking warnings' );
    unlike( $stderr, qr/Net::Netmask->new\(\) is deprecated/, 'dry run emits no Net::Netmask new() deprecation warning' );
    unlike( $stderr, qr/isn't numeric/, 'dry run emits no numeric sort warnings' );
}

done_testing;
