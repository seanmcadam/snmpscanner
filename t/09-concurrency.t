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
write_file( $cidr, "192.0.2.10/32\n192.0.2.11/32\n192.0.2.12/32\n" );

{
    no warnings 'redefine';
    no warnings 'once';
    *main::ping_target = sub ($) {
        my ($ip) = @_;
        return $ip eq '192.0.2.12' ? 0 : 1;
    };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        my $host = $session->{ip} eq '192.0.2.10' ? 'sw-a' : 'sw-b';
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => $host,
            '.1.3.6.1.2.1.1.6.0' => 'rack-12',
            '.1.3.6.1.2.1.1.4.0' => 'noc',
            '.1.3.6.1.2.1.1.3.0' => '12345',
        );
        return { $oid => $value{$oid} };
    };

    my ( $ok, $stdout, $stderr, $error ) = capture_run( '-j', '2', '-S', $snmp, '-C', $cidr );
    ok( $ok, 'concurrent scan completes' );
    is( $error, '', 'concurrent scan does not die' );
    is( $stderr, '', 'concurrent scan writes nothing to stderr' );
    is(
        $stdout,
        $header
          . "192.0.2.10,snmpv2,********,sw-a,rack-12,noc,12345\n"
          . "192.0.2.11,snmpv2,********,sw-b,rack-12,noc,12345\n",
        'concurrency 2 still emits CSV for reachable hosts and skips ping failures'
    );
}

done_testing;
