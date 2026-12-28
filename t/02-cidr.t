use strict;
use warnings;
use FindBin;
use Test::More;

my $script = "$FindBin::Bin/../snmpscan.pl";
require $script;

ok( verify_cidr('192.0.2.0/24'), 'accepts /24 in documentation range' );
ok( verify_cidr('192.0.2.10/32'), 'accepts /32' );
ok( verify_cidr('192.0.2.10'), 'accepts a bare IPv4 address as /32' );
ok( verify_cidr('10.0.0.0/16'), 'accepts the default shortest prefix, /16' );
ok( verify_cidr('10.0.0.0/17'), 'accepts /17' );
ok( verify_cidr('1.2.3.4/32'), 'accepts first octet 1' );
ok( verify_cidr('223.255.255.255/32'), 'accepts first octet 223' );

ok( !verify_cidr('10.0.0.0/15'), 'rejects prefixes shorter than the default /16' );
ok( !verify_cidr('192.0.2.0/8'), 'rejects prefixes shorter than /16' );
ok( !verify_cidr('0.0.0.0/32'), 'rejects first octet 0' );
ok( !verify_cidr('127.0.0.1/32'), 'rejects loopback' );
ok( !verify_cidr('224.0.0.1/32'), 'rejects multicast' );
ok( !verify_cidr('238.0.0.1/32'), 'rejects first octet 238' );
ok( !verify_cidr('239.0.0.1/32'), 'rejects first octet 239' );
ok( !verify_cidr('192.0.2.256/32'), 'rejects an octet above 255' );
ok( !verify_cidr('not-a-cidr'), 'rejects non-IPv4 text' );
ok( !verify_cidr('2001:db8::1'), 'rejects IPv6' );
ok( !verify_cidr(''), 'rejects an empty line' );
ok( !verify_cidr("192.0.2.0/24\r"), 'rejects a trailing carriage return' );
ok( !verify_cidr('192.0.2.0/24junk'), 'rejects trailing junk after a CIDR' );
ok( !verify_cidr('192.0.2.10 extra'), 'rejects trailing junk after a host address' );

my @slash30 = get_ips_from_block('192.0.2.0/30');
is_deeply(
    \@slash30,
    [ '192.0.2.1', '192.0.2.2' ],
    'skips network and broadcast addresses in a /30'
);

my @slash31 = get_ips_from_block('192.0.2.0/31');
is_deeply(
    \@slash31,
    [ '192.0.2.0', '192.0.2.1' ],
    'keeps both addresses in a /31 point-to-point block'
);

my @host = get_ips_from_block('192.0.2.10');
is_deeply( \@host, ['192.0.2.10'], 'bare address enumerates as a single host' );

my @slash32 = get_ips_from_block('192.0.2.10/32');
is_deeply( \@slash32, ['192.0.2.10'], '/32 enumerates as a single host' );

{
    my @warnings;
    local $SIG{__WARN__} = sub { push @warnings, @_ };
    my @bad = get_ips_from_block('not-a-cidr');
    is_deeply( \@bad, [], 'invalid Net::Netmask input enumerates as an empty list' );
    ok( scalar(@warnings) >= 1, 'invalid Net::Netmask input emits a warning' );
    like( $warnings[0], qr/Skipping CIDR 'not-a-cidr'/, 'invalid Net::Netmask warning names the skipped CIDR' );
    unlike( join( '', @warnings ), qr/deprecated|Net::Netmask->new\(\)/, 'block construction emits no new() deprecation warning' );
}

{
    my @warnings;
    local $SIG{__WARN__} = sub { push @warnings, @_ };
    my @ok = get_ips_from_block('192.0.2.0/30');
    is( scalar(@ok), 2, 'valid CIDR still enumerates usable hosts through safe_new' );
    is( scalar(@warnings), 0, 'valid safe_new construction emits no warnings' );
}

done_testing;
