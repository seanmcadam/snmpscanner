use strict;
use warnings;
use FindBin;
use File::Spec;
use File::Temp qw(tempdir);
use Test::More;

my $script = "$FindBin::Bin/../snmpscan.pl";
require $script;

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

sub capture_run {
    my (@args) = @_;
    my $stdout = '';
    {
        local *STDOUT;
        open( STDOUT, '>', \$stdout ) or die "Unable to capture stdout: $!";
        run(@args);
        close STDOUT;
    }
    return $stdout;
}

my $dir  = tempdir( CLEANUP => 1 );
my $snmp = "$dir/communities.txt";
my $cidr = "$dir/cidrs.txt";
write_file( $snmp, "public\n" );
write_file( $cidr, "192.0.2.10/32\n" );

{
    package FakePing;
    sub new {
        my ( $class, $proto, $timeout ) = @_;
        return bless { proto => $proto, timeout => $timeout }, $class;
    }
    sub ping  { return 1 }
    sub close { return 1 }

    package FakeSNMPSession;
    sub get_request { return undef }
    sub close       { return 1 }
}

{
    my ( $status, undef, $stderr ) = run_cli( '-n', '-t', '0', '-S', $snmp, '-C', $cidr );
    isnt( $status, 0, 'zero SNMP timeout is rejected' );
    like( $stderr, qr/SNMP timeout must be a positive number/, 'invalid SNMP timeout is reported' );
}

{
    my ( $status, undef, $stderr ) = run_cli( '-n', '-r', '-1', '-S', $snmp, '-C', $cidr );
    isnt( $status, 0, 'negative SNMP retries are rejected' );
    like( $stderr, qr/SNMP retries must be a non-negative integer/, 'invalid SNMP retries are reported' );
}

{
    my ( $status, undef, $stderr ) = run_cli( '-n', '-p', 'fast', '-S', $snmp, '-C', $cidr );
    isnt( $status, 0, 'non-numeric ping timeout is rejected' );
    like( $stderr, qr/ping timeout must be a positive number/, 'invalid ping timeout is reported' );
}

{
    my ( $status, undef, $stderr ) = run_cli( '-n', '-j', '0', '-S', $snmp, '-C', $cidr );
    isnt( $status, 0, 'zero concurrency is rejected' );
    like( $stderr, qr/concurrency must be a positive integer/, 'invalid concurrency is reported' );
}

{
    my ( $status, $stdout, $stderr ) =
      run_cli( '-n', '-t', '1', '-r', '0', '-p', '1.5', '-j', '2', '-S', $snmp, '-C', $cidr );
    is( $status, 0, 'valid timeout, retry, ping, and concurrency flags are accepted' );
    is( $stdout, '', 'accepted tuning flags keep quiet dry-run stdout empty' );
    is( $stderr, '', 'accepted tuning flags write nothing to stderr' );
}

{
    no warnings 'redefine';
    my @ping_timeouts;
    my @snmp_args;
    *Net::Ping::new = sub {
        my ( $class, $proto, $timeout ) = @_;
        push @ping_timeouts, $timeout;
        return FakePing->new( $proto, $timeout );
    };
    *Net::SNMP::session = sub {
        my ( $class, %args ) = @_;
        push @snmp_args, \%args;
        return ( bless( { ip => $args{-hostname} }, 'FakeSNMPSession' ), undef );
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => 'core-sw1',
            '.1.3.6.1.2.1.1.6.0' => 'rack-12',
            '.1.3.6.1.2.1.1.4.0' => 'noc',
            '.1.3.6.1.2.1.1.3.0' => '12345',
        );
        return { $oid => $value{$oid} };
    };

    my $stdout = capture_run( '-t', '1', '-r', '0', '-p', '1.5', '-S', $snmp, '-C', $cidr );
    is(
        $stdout,
        "ip,snmp_version,community,sysName,sysLocation,sysContact,sysUpTime\n"
          . "192.0.2.10,snmpv2,********,core-sw1,rack-12,noc,12345\n",
        'scan still succeeds with custom timeout and retry flags'
    );
    is( $ping_timeouts[0], '1.5', 'custom ping timeout is passed to Net::Ping' );
    is( $snmp_args[0]{-timeout}, '1', 'custom SNMP timeout is passed to Net::SNMP' );
    is( $snmp_args[0]{-retries}, '0', 'custom SNMP retries are passed to Net::SNMP' );
}

{
    no warnings 'redefine';
    my @ping_timeouts;
    my @snmp_args;
    *Net::Ping::new = sub {
        my ( $class, $proto, $timeout ) = @_;
        push @ping_timeouts, $timeout;
        return FakePing->new( $proto, $timeout );
    };
    *Net::SNMP::session = sub {
        my ( $class, %args ) = @_;
        push @snmp_args, \%args;
        return ( bless( { ip => $args{-hostname} }, 'FakeSNMPSession' ), undef );
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => 'core-sw1',
            '.1.3.6.1.2.1.1.6.0' => 'rack-12',
            '.1.3.6.1.2.1.1.4.0' => 'noc',
            '.1.3.6.1.2.1.1.3.0' => '12345',
        );
        return { $oid => $value{$oid} };
    };

    capture_run( '-S', $snmp, '-C', $cidr );
    is( $ping_timeouts[0], 2, 'default ping timeout is 2 seconds' );
    is( $snmp_args[0]{-timeout}, 2, 'default SNMP timeout is 2 seconds' );
    is( $snmp_args[0]{-retries}, 1, 'default SNMP retries is 1' );
}

done_testing;
