use strict;
use warnings;
use FindBin;
use File::Temp qw(tempdir);
use Test::More;

my $script = "$FindBin::Bin/../snmpscan.pl";
require $script;

{
    package FakeSession;
    our @CLOSED;
    sub close {
        my ($self) = @_;
        push @CLOSED, [ $self->{ip}, $self->{comm}, $self->{ver}, $self->{reason} || 'open' ];
        $self->{closed} = 1;
        return 1;
    }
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

my $dir  = tempdir( CLEANUP => 1 );
my $snmp = "$dir/communities.txt";
my $cidr = "$dir/cidrs.txt";
write_file( $snmp, "public\nprivate\n" );
write_file( $cidr, "192.0.2.10/32\n" );

{
    no warnings 'redefine';
    @FakeSession::CLOSED = ();
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        return bless { ip => $ip, comm => $comm, ver => $ver, reason => 'match' }, 'FakeSession';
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
    is( scalar(@FakeSession::CLOSED), 1, 'successful match closes the SNMP session' );
    is_deeply( $FakeSession::CLOSED[0], [ '192.0.2.10', 'public', 'snmpv2', 'match' ], 'success path closes the matching session' );
}

{
    no warnings 'redefine';
    @FakeSession::CLOSED = ();
    my $opened = 0;
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        $opened++;
        return bless { ip => $ip, comm => $comm, ver => $ver, reason => 'no-sysname' }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) { return undef };

    my $stdout = capture_run( '-S', $snmp, '-C', $cidr );
    like( $stdout, qr/\Aip,snmp_version,community,sysName,sysLocation,sysContact,sysUpTime\n\z/, 'sysName miss produces no CSV rows' );
    is( $opened, 4, 'sysName miss tries both versions and both communities' );
    is( scalar(@FakeSession::CLOSED), 4, 'sysName miss closes every opened SNMP session' );
}

{
    no warnings 'redefine';
    @FakeSession::CLOSED = ();
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        return bless { ip => $ip, comm => $comm, ver => $ver, reason => 'partial' }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        return { $oid => 'partial-sw1' } if $oid eq '.1.3.6.1.2.1.1.5.0';
        return undef;
    };

    capture_run( '-S', $snmp, '-C', $cidr );
    is( scalar(@FakeSession::CLOSED), 1, 'partial OID match still closes the SNMP session' );
}

done_testing;
