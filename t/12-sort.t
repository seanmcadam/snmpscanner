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
    my @warnings;
    {
        local *STDOUT;
        local *STDERR;
        local $SIG{__WARN__} = sub { push @warnings, @_ };
        open( STDOUT, '>', \$stdout ) or die "Unable to capture stdout: $!";
        open( STDERR, '>', \$stderr ) or die "Unable to capture stderr: $!";
        run(@args);
        close STDOUT;
        close STDERR;
    }
    return ( $stdout, $stderr, \@warnings );
}

my $dir  = tempdir( CLEANUP => 1 );
my $snmp = "$dir/communities.txt";
my $cidr = "$dir/cidrs.txt";
write_file( $snmp, "public\n" );
write_file( $cidr, "10.0.0.10/32\n10.0.0.2/32\n10.0.0.9/32\n10.0.1.0/32\n" );

{
    no warnings 'redefine';
    no warnings 'once';
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => $session->{ip},
            '.1.3.6.1.2.1.1.6.0' => 'rack',
            '.1.3.6.1.2.1.1.4.0' => 'noc',
            '.1.3.6.1.2.1.1.3.0' => '1',
        );
        return { $oid => $value{$oid} };
    };

    my ( $stdout, $stderr, $warnings ) = capture_run( '-S', $snmp, '-C', $cidr );
    my @rows = grep { $_ ne '' && $_ !~ /\Aip,/ } split /\n/, $stdout;
    is_deeply(
        \@rows,
        [
            '10.0.0.2,snmpv2,********,10.0.0.2,rack,noc,1',
            '10.0.0.9,snmpv2,********,10.0.0.9,rack,noc,1',
            '10.0.0.10,snmpv2,********,10.0.0.10,rack,noc,1',
            '10.0.1.0,snmpv2,********,10.0.1.0,rack,noc,1',
        ],
        'CSV rows are sorted numerically by IPv4 address'
    );
    is( $stderr, '', 'numeric IPv4 sort writes nothing to stderr' );
    unlike( join( '', @{$warnings} ), qr/isn't numeric|Argument .* isn't numeric/, 'numeric IPv4 sort emits no warnings' );
}

done_testing;
