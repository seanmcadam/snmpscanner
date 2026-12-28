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
    {
        local *STDOUT;
        open( STDOUT, '>', \$stdout ) or die "Unable to capture stdout: $!";
        run(@args);
        close STDOUT;
    }
    return $stdout;
}

my $header = "ip,snmp_version,community,sysName,sysLocation,sysContact,sysUpTime\n";
my $dir    = tempdir( CLEANUP => 1 );
my $snmp   = "$dir/communities.txt";
my $cidr   = "$dir/cidrs.txt";
my $one    = "$dir/one-host.txt";
write_file( $snmp, "public\n" );
write_file( $cidr, "192.0.2.10/32\n192.0.2.11/32\n" );
write_file( $one,  "192.0.2.10/32\n" );

{
    no warnings 'redefine';
    *main::ping_target       = sub ($) { return 0 };
    *main::open_snmp_session = sub ($$$) { die 'SNMP must not run when ping fails' };

    my $stdout = capture_run( '-S', $snmp, '-C', $cidr );
    is( $stdout, $header, 'hosts that fail ping produce a header and no CSV rows' );
}

{
    no warnings 'redefine';
    my @opened;
    *main::ping_target = sub ($) {
        my ($ip) = @_;
        return $ip eq '192.0.2.10' ? 1 : 0;
    };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        push @opened, [ $ip, $comm, $ver ];
        return undef unless $ver eq 'snmpv2';
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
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

    my $stdout = capture_run( '-S', $snmp, '-C', $cidr );
    is(
        $stdout,
        $header . "192.0.2.10,snmpv2,********,core-sw1,rack-12,noc,12345\n",
        'successful SNMPv2 match prints one CSV row with the community redacted'
    );
    ok( scalar(@opened) >= 1, 'scan opens an SNMP session for the pingable host' );
    is( $opened[0][0], '192.0.2.10', 'first session targets the pingable address' );
    is( $opened[0][1], 'public',     'first session uses the community from the input file' );
    is( $opened[0][2], 'snmpv2',     'scan tries SNMPv2 before SNMPv1' );
}

{
    no warnings 'redefine';
    *main::ping_target       = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) { return undef };
    *main::get_snmp_oid      = sub ($$) { die 'OID query must not run without a session' };

    my $stdout = capture_run( '-S', $snmp, '-C', $one );
    is( $stdout, $header, 'hosts that refuse every SNMP session produce a header and no CSV rows' );
}

{
    no warnings 'redefine';
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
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

    my $stdout = capture_run( '-s', '-S', $snmp, '-C', $one );
    is(
        $stdout,
        $header . "192.0.2.10,snmpv2,public,core-sw1,rack-12,noc,12345\n",
        '-s writes the matching community string in cleartext'
    );
}

done_testing;
