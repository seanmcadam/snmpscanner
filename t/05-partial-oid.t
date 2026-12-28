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
    my $ok     = 1;
    {
        local *STDOUT;
        local *STDERR;
        open( STDOUT, '>', \$stdout ) or die "Unable to capture stdout: $!";
        open( STDERR, '>', \$stderr ) or die "Unable to capture stderr: $!";
        $ok = eval { run(@args); 1 };
        close STDOUT;
        close STDERR;
    }
    return ( $ok, $stdout, $stderr, $@ );
}

my $header = "ip,snmp_version,community,sysName,sysLocation,sysContact,sysUpTime\n";
my $dir    = tempdir( CLEANUP => 1 );
my $snmp   = "$dir/communities.txt";
my $cidr   = "$dir/cidrs.txt";
write_file( $snmp, "public\n" );
write_file( $cidr, "192.0.2.10/32\n192.0.2.11/32\n" );

{
    no warnings 'redefine';
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        if ( $oid eq '.1.3.6.1.2.1.1.5.0' ) {
            my $name = $session->{ip} eq '192.0.2.10' ? 'partial-sw1' : 'core-sw2';
            return { $oid => $name };
        }
        return undef if $session->{ip} eq '192.0.2.10';
        my %value = (
            '.1.3.6.1.2.1.1.6.0' => 'rack-12',
            '.1.3.6.1.2.1.1.4.0' => 'noc',
            '.1.3.6.1.2.1.1.3.0' => '12345',
        );
        return { $oid => $value{$oid} };
    };

    my ( $ok, $stdout, $stderr, $error ) = capture_run( '-S', $snmp, '-C', $cidr );
    ok( $ok, 'scan survives a host that answers sysName but misses later OIDs' );
    is( $error, '', 'partial OID failure does not die' );
    is( $stderr, '', 'partial OID failure writes nothing to stderr' );
    is(
        $stdout,
        $header
          . "192.0.2.10,snmpv2,********,partial-sw1,none found,none found,none found\n"
          . "192.0.2.11,snmpv2,********,core-sw2,rack-12,noc,12345\n",
        'partial OID host is recorded with fallbacks and later hosts still emit CSV'
    );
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
        return { '.1.3.6.1.2.1.1.5.0' => 'missing-key-sw' } if $oid eq '.1.3.6.1.2.1.1.6.0';
        return { $oid => undef } if $oid eq '.1.3.6.1.2.1.1.4.0';
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => 'missing-key-sw',
            '.1.3.6.1.2.1.1.3.0' => '99',
        );
        return { $oid => $value{$oid} };
    };

    write_file( "$dir/one.txt", "192.0.2.10/32\n" );
    my ( $ok, $stdout, undef, $error ) = capture_run( '-S', $snmp, '-C', "$dir/one.txt" );
    ok( $ok, 'scan survives missing or undef OID values in an otherwise successful response' );
    is( $error, '', 'missing OID values do not die' );
    is(
        $stdout,
        $header . "192.0.2.10,snmpv2,********,missing-key-sw,none found,none found,99\n",
        'missing and undef OID values use the none found fallback'
    );
}

done_testing;
