#!/usr/bin/perl
#
# Author: Sean McAdam
# Website: https://github.com/seanmcadam/snmpscanner
# License: GPL v2
#
#
# Purpose:
# Tool for scanning SNMP devices across wide swaths of IP ranges
#
# Provide two files for input: list of SNMP strings, and a list of CIDRs to scan
# The script will:
#    import the list of SNMP strings
#    import the list of CIDRs and generate the IPs to check
#    ping each IP first, and skip if no response
#    Start to scan the IP with V2 first going though the SNMP strings until one responds
#    Gather System Name, Location, and contact info
#    Loop until all IPs have been checked
#    print out a CSV of the data
#

use strict;
use warnings;
use Getopt::Std;
use Net::Netmask;
use Net::Ping;
use Net::SNMP;
use Readonly;
use Socket qw(inet_aton);
use Storable qw(nfreeze thaw);

sub print_usage;
sub ping_target($);
sub get_ips_from_block($);
sub get_snmp_oid($$);
sub open_snmp_session($$$);
sub verify_cidr($);
sub run(@);
sub normalize_input_line($);
sub redact_community($);
sub oid_value($$);
sub scan_host($);
sub apply_scan_match($$);
sub scan_hosts(@);
sub parse_scan_options;

Readonly our $SNMPV1             => 'snmpv1';
Readonly our $SNMPV2             => 'snmpv2';
Readonly our $SYSNAME            => 'SYSNAME';
Readonly our $SYSCONT            => 'SYSCONTACT';
Readonly our $SYSLOC             => 'SYSLOCATION';
Readonly our $SYSUPTIME          => 'SYSUPTIME';
Readonly our $SNMPVER            => 'SNMPVERSION';
Readonly our $SNMPSTRING         => 'SNMPSTRING';
Readonly our $SNMPREADY          => 'SNMPREADY';
Readonly our $SNMP_OID_SYSUPTIME => '.1.3.6.1.2.1.1.3.0';
Readonly our $SNMP_OID_SYSCONT   => '.1.3.6.1.2.1.1.4.0';
Readonly our $SNMP_OID_SYSNAME   => '.1.3.6.1.2.1.1.5.0';
Readonly our $SNMP_OID_SYSLOC    => '.1.3.6.1.2.1.1.6.0';
Readonly our $DEFAULT_SNMP_TIMEOUT => 2;
Readonly our $DEFAULT_SNMP_RETRIES => 1;
Readonly our $DEFAULT_PING_TIMEOUT => 2;
Readonly our $DEFAULT_CONCURRENCY  => 1;
Readonly our $REDACTED_COMMUNITY   => '********';

my $VERSION   = "v0.1.0";
my $DEBUG     = 0;
my $DRYRUN    = 0;
my $VERBOSE   = 0;
my $SHOW_COMMUNITY = 0;
my $SNMP_TIMEOUT   = $DEFAULT_SNMP_TIMEOUT;
my $SNMP_RETRIES   = $DEFAULT_SNMP_RETRIES;
my $PING_TIMEOUT   = $DEFAULT_PING_TIMEOUT;
my $CONCURRENCY    = $DEFAULT_CONCURRENCY;
my $progname  = ( split( /\//, $0 ) )[-1];
my $file_CIDR = '';
my $file_SNMP = '';
my %SCANIP    = ();
my @SNMP      = ();
my @SNMPVER   = ( $SNMPV2, $SNMPV1 );

our $opt_C = 0;
our $opt_d = 0;
our $opt_h = 0;
our $opt_j;
our $opt_n = 0;
our $opt_p;
our $opt_r;
our $opt_s = 0;
our $opt_S = 0;
our $opt_t;
our $opt_v = 0;
our $opt_V = 0;

sub run(@) {
    my (@args) = @_;
    local @ARGV = @args;

    $DEBUG     = 0;
    $DRYRUN    = 0;
    $VERBOSE   = 0;
    $SHOW_COMMUNITY = 0;
    $SNMP_TIMEOUT   = $DEFAULT_SNMP_TIMEOUT;
    $SNMP_RETRIES   = $DEFAULT_SNMP_RETRIES;
    $PING_TIMEOUT   = $DEFAULT_PING_TIMEOUT;
    $CONCURRENCY    = $DEFAULT_CONCURRENCY;
    $file_CIDR = '';
    $file_SNMP = '';
    %SCANIP    = ();
    @SNMP      = ();
    $opt_C     = 0;
    $opt_d     = 0;
    $opt_h     = 0;
    $opt_j     = undef;
    $opt_n     = 0;
    $opt_p     = undef;
    $opt_r     = undef;
    $opt_s     = 0;
    $opt_S     = 0;
    $opt_t     = undef;
    $opt_v     = 0;
    $opt_V     = 0;

    getopts('C:dhj:np:r:sS:t:vV');

    if ($opt_d) {
        $DEBUG = 1;
    }

    if ($opt_h) {
        print_usage();
    }

    if ($opt_n) {
        $DRYRUN = 1;
    }

    if ($opt_v) {
        $VERBOSE = 1;
    }

    if ($opt_s) {
        $SHOW_COMMUNITY = 1;
    }

    if ($opt_V) {
        print "$progname: $VERSION\n";
        exit;
    }

    parse_scan_options();

    if ( !$opt_S ) {
        print "Missing SNMP String input file\n";
        print_usage();
    }

    if ( !$opt_C ) {
        print "Missing CIDR Input file\n";
        print_usage();
    }

    $file_SNMP = $opt_S;
    $file_CIDR = $opt_C;

    # ----------------------
    # Open SNMP File
    #
    # ----------------------
    print "Open SNMP\n" if $DEBUG;
    open( SNMP, $file_SNMP ) || die "Unable to open SNMP File: '$file_SNMP'\n";
    while (<SNMP>) {
        my $snmp = normalize_input_line($_);
        next if $snmp eq '' || $snmp =~ /\A#/;
        push( @SNMP, $snmp );

        print "Adding SNMP String: '" . redact_community($snmp) . "'\n" if $DEBUG or $VERBOSE;

    }
    close SNMP;

    # ----------------------
    # Open CIDR File
    #
    # ----------------------
    open( CIDR, $file_CIDR ) || die "Unable to open CIDR File: '$file_CIDR'\n";
    while (<CIDR>) {
        my $cidr = normalize_input_line($_);
        $cidr =~ s/\s*#.*\z//;
        $cidr =~ s/\s+\z//;
        next if $cidr eq '';

        print "Adding CIDR Block: '$cidr'\n" if $DEBUG;

        if ( !verify_cidr($cidr) ) {
            print "BAD CIDR: '$cidr', SKIPPING\n" if $VERBOSE;
            next;
        }

        foreach my $ip ( get_ips_from_block($cidr) ) {

            print "\t$ip\n" if $DEBUG;

            if ( !defined $SCANIP{$ip} ) {
                $SCANIP{$ip} = {};
            }

        }
    }
    close CIDR;

    print "Using " . scalar( keys(%SCANIP) ) . " IP Addresses\n" if $VERBOSE;

    if ($DRYRUN) {
        return;
    }

    # ----------------------
    # Scan the IPs
    #
    # ----------------------
    scan_hosts( sort { unpack( 'N', inet_aton($a) ) <=> unpack( 'N', inet_aton($b) ) } keys(%SCANIP) );

    # ---------------------------
    # Output Section
    # ---------------------------
    foreach my $ip ( sort { unpack( 'N', inet_aton($a) ) <=> unpack( 'N', inet_aton($b) ) } ( keys(%SCANIP) ) ) {
        if ( $SCANIP{$ip}->{$SNMPREADY} ) {
            my $ipref       = $SCANIP{$ip};
            my $sysname     = $ipref->{$SYSNAME};
            my $sysloc      = $ipref->{$SYSLOC};
            my $syscont     = $ipref->{$SYSCONT};
            my $sysuptime   = $ipref->{$SYSUPTIME};
            my $snmp_ver    = $ipref->{$SNMPVER};
            my $snmp_string = redact_community( $ipref->{$SNMPSTRING} );
            print "$ip,$snmp_ver,$snmp_string,$sysname,$sysloc,$syscont\n";
        }
    }

    return;
}

#----------------------------------------------------------------
#
# Returns result = \{ oid => 'value' }
#
#----------------------------------------------------------------
sub get_snmp_oid($$) {
    my ( $session, $oid ) = @_;

    my $result = $session->get_request( -varbindlist => [$oid], );
    if ( !defined $result ) {
        print "get_snmp_oid() NO Result for $oid\n" if $DEBUG;
        return;
    }

    if ( !defined oid_value( $result, $oid ) ) {
        print "get_snmp_oid() missing OID $oid\n" if $DEBUG;
        return;
    }

    $result;
}

#----------------------------------------------------------------
sub open_snmp_session($$$) {
    my ( $ip, $comm, $ver ) = @_;

    my ( $session, $error ) = Net::SNMP->session(
        -hostname  => $ip,
        -community => $comm,
        -version   => $ver,
        -timeout   => $SNMP_TIMEOUT,
        -retries   => $SNMP_RETRIES,
    );

    if ($error) {
        print( "Failed to Open SNMP Session with $ip: " . $error . "\n" ) if $DEBUG;
    }

    $session;
}

#----------------------------------------------------------------
sub get_ips_from_block($) {
    my ($cidr) = @_;
    my $block  = Net::Netmask->safe_new($cidr);
    if ( !$block ) {
        my $error = Net::Netmask->errstr || 'invalid network block';
        warn "Skipping CIDR '$cidr': $error\n";
        return;
    }
    my @ips = $block->enumerate();
    @ips;
}

#----------------------------------------------------------------
sub ping_target($) {
    my ($target) = @_;
    my $P        = Net::Ping->new( "icmp", $PING_TIMEOUT );
    my $ret      = 0;

    if ( $P->ping($target) ) {
        $ret = 1;
    }
    else {
        $ret = 0;
    }
    $P->close();
    $ret;
}

#----------------------------------------------------------------
sub verify_cidr($) {
    my ($cidr) = @_;
    my $ret = 0;
    my ( $a, $b, $c, $d, $mask );

    if ( $cidr =~ /\A(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)\z/ ) {
        $a    = $1;
        $b    = $2;
        $c    = $3;
        $d    = $4;
        $mask = $5;
    }
    elsif ( $cidr =~ /\A(\d+)\.(\d+)\.(\d+)\.(\d+)\z/ ) {
        $a    = $1;
        $b    = $2;
        $c    = $3;
        $d    = $4;
        $mask = 32;
    }
    else {
        print "BAD CIDR:$cidr\n" if $DEBUG or $VERBOSE;
        return $ret;
    }

    if ( $a > 0 && $a < 239 ) {
        if ( $b >= 0 && $b < 256 ) {
            if ( $c >= 0 && $c < 256 ) {
                if ( $d >= 0 && $d < 256 ) {
                    if ( $mask > 16 && $mask < 33 ) {
                        $ret = 1;
                    }
                    else {
                        print "CIDR:$cidr -> BAD MASK: $mask\n" if $DEBUG or $VERBOSE;
                    }
                }
                else {
                    print "CIDR:$cidr -> FOURTH OCTET OUT OF RANGE: $d\n" if $DEBUG or $VERBOSE;
                }
            }
            else {
                print "CIDR:$cidr -> THIRD OCTET OUT OF RANGE: $c\n" if $DEBUG or $VERBOSE;
            }
        }
        else {
            print "CIDR:$cidr -> SECOND OCTET OUT OF RANGE: $b\n" if $DEBUG or $VERBOSE;
        }
    }
    else {
        print "CIDR:$cidr -> FIRST OCTET OUT OF RANGE: $a\n" if $DEBUG or $VERBOSE;
    }

    $ret;
}

#----------------------------------------------------------------
sub print_usage {
    print "$progname [options]\n";
    print "\tOptions:\n";
    print "\t-C File of CIDRs to scan\n";
    print "\t-S File of SNMP Strings to use\n";
    print "\t-v Be Verbose\n";
    print "\t-V print version info\n";
    print "\t-h print this message\n";
    print "\t-n Dry Run, dont do anything\n";
    print "\t-d Turn on DEBUG\n";
    print "\t-s Show community strings in cleartext (default is redacted)\n";
    print "\t-t SNMP timeout in seconds (default $DEFAULT_SNMP_TIMEOUT)\n";
    print "\t-r SNMP retries (default $DEFAULT_SNMP_RETRIES)\n";
    print "\t-p Ping timeout in seconds (default $DEFAULT_PING_TIMEOUT)\n";
    print "\t-j Worker concurrency (default $DEFAULT_CONCURRENCY)\n";
    exit;
}

#----------------------------------------------------------------
sub normalize_input_line($) {
    my ($line) = @_;
    $line = '' unless defined $line;
    $line =~ s/\r?\n\z//;
    $line =~ s/\r\z//;
    $line =~ s/\A\s+//;
    $line =~ s/\s+\z//;
    return $line;
}

#----------------------------------------------------------------
sub redact_community($) {
    my ($community) = @_;
    return $community if $SHOW_COMMUNITY;
    return $REDACTED_COMMUNITY;
}

#----------------------------------------------------------------
sub oid_value($$) {
    my ( $result, $oid ) = @_;
    return undef unless defined $result && ref($result) eq 'HASH';
    return undef unless exists $result->{$oid};
    return $result->{$oid};
}

#----------------------------------------------------------------
sub parse_scan_options {
    if ( defined $opt_t ) {
        die "$progname: SNMP timeout must be a positive number\n"
          unless $opt_t =~ /\A\d+(?:\.\d+)?\z/ && $opt_t > 0;
        $SNMP_TIMEOUT = $opt_t;
    }
    if ( defined $opt_r ) {
        die "$progname: SNMP retries must be a non-negative integer\n"
          unless $opt_r =~ /\A\d+\z/;
        $SNMP_RETRIES = $opt_r;
    }
    if ( defined $opt_p ) {
        die "$progname: ping timeout must be a positive number\n"
          unless $opt_p =~ /\A\d+(?:\.\d+)?\z/ && $opt_p > 0;
        $PING_TIMEOUT = $opt_p;
    }
    if ( defined $opt_j ) {
        die "$progname: concurrency must be a positive integer\n"
          unless $opt_j =~ /\A[1-9]\d*\z/;
        $CONCURRENCY = $opt_j;
    }
    return;
}

#----------------------------------------------------------------
sub scan_host($) {
    my ($ip) = @_;
    my $snmp_ver;
    my $snmp_string;

    print "$ip: " if $VERBOSE;

    if ( !ping_target($ip) ) {
        print "SKIP\n" if $VERBOSE;
        return;
    }
    else {
        print "\n"                       if $VERBOSE;
        print "PINGABLE $ip, continue\n" if $DEBUG;
    }

  VERSION: foreach my $v (@SNMPVER) {
        $snmp_ver = $v;

        print "\tSNMP VER: $v\n" if $VERBOSE;

        foreach my $s (@SNMP) {
            my $session;
            my $sysname;
            my $sysloc;
            my $syscont;
            my $sysuptime;
            $snmp_string = $s;

            print "\t\tSNMP STR: " . redact_community($s) . "\n" if $VERBOSE;

            if ( defined( $session = open_snmp_session( $ip, $snmp_string, $snmp_ver ) ) ) {
                my $result_ref;

                #
                # IF THE FIRST QUERY MISSES, SKIP THE REST AND GO TO THE NEXT STRING/VER
                #
                if ( !( $result_ref = get_snmp_oid( $session, $SNMP_OID_SYSNAME ) ) ) {
                    print "SYSNAME: Unknown\n"  if $DEBUG;
                    print "\t\t\tNO RESPONSE\n" if $VERBOSE;
                    next;
                }
                $sysname = oid_value( $result_ref, $SNMP_OID_SYSNAME );
                if ( !defined $sysname ) {
                    print "SYSNAME: Unknown\n"  if $DEBUG;
                    print "\t\t\tNO RESPONSE\n" if $VERBOSE;
                    next;
                }

                if ( !( $result_ref = get_snmp_oid( $session, $SNMP_OID_SYSLOC ) ) ) {
                    print "LOCATION: Unknown\n" if $DEBUG;
                    $sysloc = 'none found';
                }
                else {
                    $sysloc = oid_value( $result_ref, $SNMP_OID_SYSLOC );
                    $sysloc = 'none found' unless defined $sysloc;
                }

                if ( !( $result_ref = get_snmp_oid( $session, $SNMP_OID_SYSCONT ) ) ) {
                    print "CONTACT: Unknown\n" if $DEBUG;
                    $syscont = 'none found';
                }
                else {
                    $syscont = oid_value( $result_ref, $SNMP_OID_SYSCONT );
                    $syscont = 'none found' unless defined $syscont;
                }

                if ( !( $result_ref = get_snmp_oid( $session, $SNMP_OID_SYSUPTIME ) ) ) {
                    print "SYSUPTIME: Unknown\n" if $DEBUG;
                    $sysuptime = 'none found';
                }
                else {
                    $sysuptime = oid_value( $result_ref, $SNMP_OID_SYSUPTIME );
                    $sysuptime = 'none found' unless defined $sysuptime;
                }

                my $match = {
                    $SYSNAME    => $sysname,
                    $SYSLOC     => $sysloc,
                    $SYSCONT    => $syscont,
                    $SYSUPTIME  => $sysuptime,
                    $SNMPVER    => $snmp_ver,
                    $SNMPSTRING => $snmp_string,
                    $SNMPREADY  => 1,
                };

                print "SYSNAME: '$sysname'\n"       if $DEBUG;
                print "SYSLOC: '$sysloc'\n"         if $DEBUG;
                print "SYSCONT: '$syscont'\n"       if $DEBUG;
                print "SYSUPTIME: '$sysuptime'\n"   if $DEBUG;
                print "SYSVER: '$snmp_ver'\n"       if $DEBUG;
                print "SYSSTRING: '" . redact_community($snmp_string) . "'\n" if $DEBUG;

                return $match;
            }
            else {
                print "Cannot open session: $ip, " . redact_community($snmp_string) . ", $snmp_ver\n" if $DEBUG;
            }
        }
    }

    return;
}

#----------------------------------------------------------------
sub apply_scan_match($$) {
    my ( $ip, $match ) = @_;
    return unless $match;
    my $ipref = $SCANIP{$ip};
    $ipref->{$SYSNAME}    = $match->{$SYSNAME};
    $ipref->{$SYSLOC}     = $match->{$SYSLOC};
    $ipref->{$SYSCONT}    = $match->{$SYSCONT};
    $ipref->{$SYSUPTIME}  = $match->{$SYSUPTIME};
    $ipref->{$SNMPVER}    = $match->{$SNMPVER};
    $ipref->{$SNMPSTRING} = $match->{$SNMPSTRING};
    $ipref->{$SNMPREADY}  = 1;
    return;
}

#----------------------------------------------------------------
sub scan_hosts(@) {
    my (@ips) = @_;
    return unless @ips;

    if ( $CONCURRENCY <= 1 || @ips == 1 ) {
        foreach my $ip (@ips) {
            apply_scan_match( $ip, scan_host($ip) );
        }
        return;
    }

    my $active = 0;
    my %worker;
    my $collect = sub {
        my $pid = wait();
        return 0 if $pid < 0;
        my $job = delete $worker{$pid};
        $active--;
        return 1 unless $job;
        my $reader = $job->{reader};
        my $header = '';
        my $got    = read( $reader, $header, 4 );
        if ( defined $got && $got == 4 ) {
            my $length  = unpack( 'N', $header );
            my $payload = '';
            my $offset  = 0;
            while ( $offset < $length ) {
                my $n = read( $reader, $payload, $length - $offset, $offset );
                last unless $n;
                $offset += $n;
            }
            my $result = thaw($payload) if $offset == $length;
            apply_scan_match( $job->{ip}, $result->{match} ) if $result;
        }
        close $reader;
        return 1;
    };

    foreach my $ip (@ips) {
        while ( $active >= $CONCURRENCY ) {
            last unless $collect->();
        }

        pipe( my $reader, my $writer ) or die "Unable to create worker pipe: $!\n";
        my $pid = fork();
        die "Unable to fork worker: $!\n" unless defined $pid;
        if ( $pid == 0 ) {
            close $reader;
            my $match   = scan_host($ip);
            my $payload = nfreeze( { ip => $ip, match => $match } );
            print {$writer} pack( 'N', length($payload) ), $payload;
            close $writer;
            exit 0;
        }
        close $writer;
        $worker{$pid} = { ip => $ip, reader => $reader };
        $active++;
    }

    while ( $active > 0 ) {
        last unless $collect->();
    }

    return;
}

run(@ARGV) unless caller;

1;
