use strict;
use warnings;
use FindBin;
use File::Temp qw(tempdir);
use Test::More;

my $script = "$FindBin::Bin/../snmpscan.pl";
require $script;

{
    package FakeSession;
    sub close { return 1 }
}

sub write_file {
    my ( $path, $content ) = @_;
    open( my $fh, '>', $path ) or die "Unable to write $path: $!";
    print {$fh} $content;
    close $fh;
}

sub capture_run {
    my (@args) = @_;
    my $stdout = '';
    my $stderr = '';
    {
        local *STDOUT;
        local *STDERR;
        open( STDOUT, '>', \$stdout ) or die "Unable to capture stdout: $!";
        open( STDERR, '>', \$stderr ) or die "Unable to capture stderr: $!";
        run(@args);
        close STDOUT;
        close STDERR;
    }
    return ( $stdout, $stderr );
}

my $header = "ip,snmp_version,community,sysName,sysLocation,sysContact,sysUpTime\n";
my $dir    = tempdir( CLEANUP => 1 );
my $snmp   = "$dir/communities.txt";
my $cidr   = "$dir/cidrs.txt";
write_file( $snmp, "public\n" );
write_file( $cidr, "192.0.2.10/32\n" );

{
    no warnings 'redefine';
    my $ping_calls = 0;
    *main::ping_target = sub ($) {
        $ping_calls++;
        return 0;
    };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => 'icmp-blocked',
            '.1.3.6.1.2.1.1.6.0' => 'rack-12',
            '.1.3.6.1.2.1.1.4.0' => 'noc',
            '.1.3.6.1.2.1.1.3.0' => '12345',
        );
        return { $oid => $value{$oid} };
    };

    my ($stdout) = capture_run( '-S', $snmp, '-C', $cidr );
    is( $stdout, $header, 'without -P a failed ping still skips SNMP' );
    is( $ping_calls, 1, 'without -P the scanner still pings the host' );
}

{
    no warnings 'redefine';
    my $ping_calls = 0;
    my @opened;
    *main::ping_target = sub ($) {
        $ping_calls++;
        die 'ping must not run when -P is set';
    };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        push @opened, [ $ip, $comm, $ver ];
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => 'icmp-blocked',
            '.1.3.6.1.2.1.1.6.0' => 'rack-12',
            '.1.3.6.1.2.1.1.4.0' => 'noc',
            '.1.3.6.1.2.1.1.3.0' => '12345',
        );
        return { $oid => $value{$oid} };
    };

    my ( $stdout, $stderr ) = capture_run( '-P', '-v', '-S', $snmp, '-C', $cidr );
    is( $ping_calls, 0, '-P skips ICMP ping entirely' );
    is( scalar(@opened), 1, '-P still opens an SNMP session' );
    is(
        $stdout,
        $header . "192.0.2.10,snmpv2,********,icmp-blocked,rack-12,noc,12345\n",
        '-P records a host that would have failed ping'
    );
    unlike( $stdout, qr/SKIP PING|SNMP VER/, '-P verbose progress stays off stdout' );
    like( $stderr, qr/SNMP VER: snmpv2/, '-P verbose progress is written to stderr' );
}

done_testing;
