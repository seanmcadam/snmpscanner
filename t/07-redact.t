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

my $dir  = tempdir( CLEANUP => 1 );
my $snmp = "$dir/communities.txt";
my $cidr = "$dir/cidrs.txt";
write_file( $snmp, "s3cret-community\n" );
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

    my ( $stdout, $stderr ) = capture_run( '-v', '-d', '-S', $snmp, '-C', $cidr );
    unlike( $stderr, qr/s3cret-community/, 'verbose and debug output omit the cleartext community by default' );
    like( $stderr, qr/\*\*\*\*\*\*\*\*/, 'verbose and debug output show the redaction marker' );
    unlike( $stdout, qr/s3cret-community/, 'CSV omits the cleartext community by default' );
    like(
        $stdout,
        qr/192\.0\.2\.10,snmpv2,\*\*\*\*\*\*\*\*,core-sw1,rack-12,noc,12345/,
        'CSV redacts the community column by default'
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
        my %value = (
            '.1.3.6.1.2.1.1.5.0' => 'core-sw1',
            '.1.3.6.1.2.1.1.6.0' => 'rack-12',
            '.1.3.6.1.2.1.1.4.0' => 'noc',
            '.1.3.6.1.2.1.1.3.0' => '12345',
        );
        return { $oid => $value{$oid} };
    };

    my ( $stdout, $stderr ) = capture_run( '-v', '-d', '-s', '-S', $snmp, '-C', $cidr );
    like( $stderr, qr/s3cret-community/, '-s restores cleartext community strings in logs' );
    like(
        $stdout,
        qr/192\.0\.2\.10,snmpv2,s3cret-community,core-sw1,rack-12,noc,12345/,
        '-s writes the community column in cleartext'
    );
}

done_testing;
