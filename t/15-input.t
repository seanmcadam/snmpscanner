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
write_file( $snmp, "  public  \n\n# ignored\n\t\nprivate\n" );
write_file( $cidr, "192.0.2.10/32\n" );

{
    no warnings 'redefine';
    no warnings 'once';
    my @opened;
    *main::ping_target = sub ($) { return 1 };
    *main::open_snmp_session = sub ($$$) {
        my ( $ip, $comm, $ver ) = @_;
        push @opened, $comm;
        return undef;
    };
    *main::get_snmp_oid = sub ($$) { die 'OID query must not run without a session' };

    capture_run( '-S', $snmp, '-C', $cidr );
    is_deeply(
        \@opened,
        [ 'public', 'private', 'public', 'private' ],
        'community file trims whitespace and skips blank lines and comments'
    );
    ok( !grep( { $_ eq '' } @opened ), 'blank community lines are not probed' );
}

done_testing;
