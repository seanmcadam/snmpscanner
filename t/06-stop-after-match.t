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
write_file( $snmp, "public\nprivate\n" );
write_file( $cidr, "192.0.2.10/32\n" );

{
    no warnings 'redefine';
    my @opened;
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        push @opened, [ $ip, $comm, $ver ];
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => $session->{ver} eq 'snmpv2' ? 'v2-host' : 'v1-host',
            '.1.3.6.1.2.1.1.6.0' => 'rack-12',
            '.1.3.6.1.2.1.1.4.0' => 'noc',
            '.1.3.6.1.2.1.1.3.0' => '12345',
        );
        return { $oid => $value{$oid} };
    };

    my $stdout = capture_run( '-s', '-S', $snmp, '-C', $cidr );
    is(
        $stdout,
        $header . "192.0.2.10,snmpv2,public,v2-host,rack-12,noc,12345\n",
        'SNMPv2 match is kept even when SNMPv1 would also succeed'
    );
    is( scalar(@opened), 1, 'scan opens only the first matching session' );
    is_deeply( $opened[0], [ '192.0.2.10', 'public', 'snmpv2' ], 'first and only session is SNMPv2 with the first community' );
    ok( !grep( { $_->[2] eq 'snmpv1' } @opened ), 'SNMPv1 is not probed after an SNMPv2 match' );
    ok( !grep( { $_->[1] eq 'private' } @opened ), 'later community strings are not probed after a match' );
}

{
    no warnings 'redefine';
    my @opened;
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        push @opened, [ $ip, $comm, $ver ];
        return undef if $ver eq 'snmpv2';
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => 'v1-only',
            '.1.3.6.1.2.1.1.6.0' => 'rack-9',
            '.1.3.6.1.2.1.1.4.0' => 'ops',
            '.1.3.6.1.2.1.1.3.0' => '7',
        );
        return { $oid => $value{$oid} };
    };

    my $stdout = capture_run( '-s', '-S', $snmp, '-C', $cidr );
    is(
        $stdout,
        $header . "192.0.2.10,snmpv1,public,v1-only,rack-9,ops,7\n",
        'SNMPv1 is still used when SNMPv2 does not match'
    );
    ok( scalar( grep { $_->[2] eq 'snmpv2' } @opened ) >= 1, 'SNMPv2 is attempted first' );
    is( $opened[-1][2], 'snmpv1', 'SNMPv1 match stops further probing' );
    is(
        scalar( grep { $_->[1] eq 'private' && $_->[2] eq 'snmpv1' } @opened ),
        0,
        'later communities are skipped after the SNMPv1 match'
    );
}

done_testing;
