use strict;
use warnings;
use FindBin;
use Test::More;

my $script = "$FindBin::Bin/../snmpscan.pl";
ok( -f $script, 'snmpscan.pl exists' );

my $output = `$^X -cw $script 2>&1`;
my $status = $? >> 8;

is( $status, 0, 'perl -cw snmpscan.pl exits 0' );
like( $output, qr/syntax OK/, 'perl -cw reports syntax OK' );
unlike( $output, qr/warning/i, 'perl -cw emits no warnings' );

done_testing;
