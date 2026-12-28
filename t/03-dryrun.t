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
    return ( $status, slurp($stdoutf), slurp($stderrf) );
}

my $dir  = tempdir( CLEANUP => 1 );
my $snmp = "$dir/communities.txt";
my $cidr = "$dir/cidrs.txt";

write_file( $snmp, "public\nprivate\n" );
write_file( $cidr, "192.0.2.0/30\n192.0.2.1/32\nbad-line\n10.0.0.0/15\n" );

{
    my ( $status, $stdout, $stderr ) = run_cli( '-n', '-S', $snmp, '-C', $cidr );
    is( $status, 0, 'dry run exits 0' );
    unlike( $stdout, qr/Open CIDR/, 'dry run no longer prints Open CIDR' );
    is( $stdout, '', 'quiet dry run writes nothing to stdout' );
    is( $stderr, '', 'quiet dry run writes nothing to stderr' );
}

{
    my ( $status, $stdout, $stderr ) = run_cli( '-n', '-v', '-S', $snmp, '-C', $cidr );
    is( $status, 0, 'verbose dry run exits 0' );
    is( $stdout, '', 'verbose dry run keeps stdout empty' );
    like( $stderr, qr/Adding SNMP String: '\*\*\*\*\*\*\*\*'/, 'verbose dry run redacts community strings by default' );
    unlike( $stderr, qr/Adding SNMP String: 'public'/, 'verbose dry run does not print the public community in cleartext' );
    unlike( $stderr, qr/Adding SNMP String: 'private'/, 'verbose dry run does not print the private community in cleartext' );
    like( $stderr, qr/BAD CIDR: 'bad-line', SKIPPING/, 'verbose dry run reports invalid CIDR lines' );
    like( $stderr, qr/BAD MASK: 15/, 'verbose dry run reports a rejected /15' );
    like( $stderr, qr/Using 2 IP Addresses/, 'overlapping blocks collapse to unique usable addresses' );
    unlike( $stderr, qr/Open CIDR/, 'verbose dry run does not print Open CIDR' );
}

{
    my ( $status, $stdout, $stderr ) = run_cli( '-n', '-d', '-S', $snmp, '-C', $cidr );
    is( $status, 0, 'debug dry run exits 0' );
    is( $stdout, '', 'debug dry run keeps stdout empty' );
    like( $stderr, qr/^Open SNMP$/m, 'debug dry run still prints Open SNMP' );
    like( $stderr, qr/Adding CIDR Block: '192.0.2.0\/30'/, 'debug dry run lists accepted CIDR blocks' );
    like( $stderr, qr/\t192\.0\.2\.1/, 'debug dry run lists usable expanded addresses' );
    unlike( $stderr, qr/^\t192\.0\.2\.0$/m, 'debug dry run omits the /30 network address' );
    unlike( $stderr, qr/^\t192\.0\.2\.3$/m, 'debug dry run omits the /30 broadcast address' );
    unlike( $stderr, qr/Open CIDR/, 'debug dry run does not print Open CIDR' );
}

{
    my ( $status, $stdout, $stderr ) = run_cli( '-n', '-v', '-s', '-S', $snmp, '-C', $cidr );
    is( $status, 0, 'verbose dry run with -s exits 0' );
    is( $stdout, '', 'verbose dry run with -s keeps stdout empty' );
    like( $stderr, qr/Adding SNMP String: 'public'/, '-s shows the public community in cleartext' );
    like( $stderr, qr/Adding SNMP String: 'private'/, '-s shows each community string in cleartext' );
}

{
    my $crlf_snmp = "$dir/communities-crlf.txt";
    my $crlf_cidr = "$dir/cidrs-crlf.txt";
    write_file( $crlf_snmp, "  public  \r\n\r\n# ignored\r\nprivate\r\n" );
    write_file( $crlf_cidr, "  192.0.2.0/30  \r\n\r\n# lab range\r\n192.0.2.8/32 # host\r\nbad-line\r\n" );

    my ( $status, $stdout, $stderr ) = run_cli( '-n', '-v', '-S', $crlf_snmp, '-C', $crlf_cidr );
    is( $status, 0, 'CRLF dry run exits 0' );
    is( $stdout, '', 'CRLF dry run keeps stdout empty' );
    like( $stderr, qr/Using 3 IP Addresses/, 'CRLF, comments, and whitespace still expand unique usable addresses' );
    unlike( $stderr, qr/BAD CIDR: '192.0.2.0\/30/, 'trimmed CRLF CIDR lines are accepted' );
}

{
    my $prefix_cidr = "$dir/prefix.txt";
    write_file( $prefix_cidr, "192.0.2.0/23\n192.0.2.0/24\n" );
    my ( $status, $stdout, $stderr ) = run_cli( '-n', '-v', '-m', '24', '-S', $snmp, '-C', $prefix_cidr );
    is( $status, 0, 'custom minimum prefix exits 0' );
    is( $stdout, '', 'custom minimum prefix keeps stdout empty' );
    like( $stderr, qr/BAD MASK: 23/, '-m 24 rejects a /23 block' );
    like( $stderr, qr/Using 254 IP Addresses/, '-m 24 still expands the /24 usable hosts' );
}

{
    my ( $status, undef, $stderr ) = run_cli( '-n', '-m', '33', '-S', $snmp, '-C', $cidr );
    isnt( $status, 0, 'minimum prefix above 32 is rejected' );
    like( $stderr, qr/minimum prefix length must be an integer from 0 to 32/, 'invalid minimum prefix is reported' );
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
