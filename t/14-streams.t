use strict;
use warnings;
use FindBin;
use File::Spec;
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

    my ( $stdout, $stderr ) = capture_run( '-v', '-S', $snmp, '-C', $cidr );
    is(
        $stdout,
        $header . "192.0.2.10,snmpv2,********,core-sw1,rack-12,noc,12345\n",
        '-v leaves stdout as CSV only'
    );
    like( $stderr, qr/Adding SNMP String:/, '-v writes community load progress to stderr' );
    like( $stderr, qr/Using 1 IP Addresses/, '-v writes the address count to stderr' );
    like( $stderr, qr/SNMP VER: snmpv2/, '-v writes scan progress to stderr' );
    unlike( $stdout, qr/Adding SNMP String:|Using |SNMP VER:/, '-v progress does not leak into stdout' );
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

    my ( $stdout, $stderr ) = capture_run( '-d', '-S', $snmp, '-C', $cidr );
    is(
        $stdout,
        $header . "192.0.2.10,snmpv2,********,core-sw1,rack-12,noc,12345\n",
        '-d leaves stdout as CSV only'
    );
    like( $stderr, qr/^Open SNMP$/m, '-d writes debug progress to stderr' );
    like( $stderr, qr/PINGABLE 192\.0\.2\.10, continue/, '-d writes ping diagnostics to stderr' );
    like( $stderr, qr/SYSNAME: 'core-sw1'/, '-d writes OID diagnostics to stderr' );
    unlike( $stdout, qr/Open SNMP|PINGABLE|SYSNAME:/, '-d progress does not leak into stdout' );
}

done_testing;
