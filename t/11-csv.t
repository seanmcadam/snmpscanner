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

my $dir  = tempdir( CLEANUP => 1 );
my $snmp = "$dir/communities.txt";
my $cidr = "$dir/cidrs.txt";
write_file( $snmp, "public\n" );
write_file( $cidr, "192.0.2.10/32\n" );

{
    no warnings 'redefine';
    no warnings 'once';
    my @queried;
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        return bless { ip => $ip, comm => $comm, ver => $ver }, 'FakeSession';
    };
    *main::get_snmp_oid = sub ($$) {
        my ( $session, $oid ) = @_;
        push @queried, $oid;
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => 'sw,1',
            '.1.3.6.1.2.1.1.6.0' => "rack \"A\"\nfloor 2",
            '.1.3.6.1.2.1.1.4.0' => 'noc, oncall',
            '.1.3.6.1.2.1.1.3.0' => '12345',
        );
        return { $oid => $value{$oid} };
    };

    my $stdout = capture_run( '-S', $snmp, '-C', $cidr );
    like( $stdout, qr/\Aip,snmp_version,community,sysName,sysLocation,sysContact,sysUpTime\n/, 'CSV starts with a header row' );
    like( $stdout, qr/"sw,1"/, 'CSV quotes a sysName that contains a comma' );
    like( $stdout, qr/"rack ""A""\nfloor 2"/, 'CSV quotes and doubles quotes, and keeps an embedded newline' );
    like( $stdout, qr/"noc, oncall"/, 'CSV quotes a sysContact that contains a comma' );
    like( $stdout, qr/,12345\n\z/, 'CSV includes sysUpTime as the last column' );
    ok( grep( { $_ eq '.1.3.6.1.2.1.1.3.0' } @queried ), 'sysUpTime is queried and written to CSV' );
}

{
    is( csv_field('plain'), 'plain', 'plain CSV fields stay unquoted' );
    is( csv_field('a,b'), '"a,b"', 'CSV quotes fields that contain commas' );
    is( csv_field('say "hi"'), '"say ""hi"""', 'CSV doubles embedded quotes' );
    is( csv_field("line1\nline2"), "\"line1\nline2\"", 'CSV quotes fields that contain newlines' );
}

done_testing;
