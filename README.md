# snmpscanner

`snmpscan.pl` scans IPv4 ranges for SNMP agents. It reads community strings and CIDR blocks from two files, optionally pings each address, then tries SNMPv2 followed by SNMPv1. Hosts that answer are written as CSV on standard output.

## Dependencies

The script needs Perl and these modules:

- `Getopt::Std` (ships with Perl)
- `Net::Netmask`
- `Net::Ping` (ships with Perl)
- `Net::SNMP`
- `Readonly`
- `Socket` (ships with Perl)
- `Storable` (ships with Perl)

Install the CPAN modules from the repository root:

```
cpanm --installdeps .
```

ICMP ping uses a raw socket. On many systems that requires root or `CAP_NET_RAW`. If ping cannot run, pass `-P` to skip ICMP and probe SNMP directly.

## Usage

```
snmpscan.pl -S <community-file> -C <cidr-file> [options]
```

`-S` and `-C` are required unless you pass `-h` or `-V`. Unknown options, a missing required file argument, and other usage errors exit with status 1. `-h` prints usage and exits 0.

| Flag | Meaning |
| --- | --- |
| `-C FILE` | File of IPv4 CIDR blocks or host addresses to scan |
| `-S FILE` | File of SNMP community strings, one per line |
| `-v` | Verbose progress on standard error |
| `-d` | Debug progress on standard error |
| `-n` | Dry run: load and expand the input files, then exit without pinging or querying SNMP |
| `-s` | Show community strings in cleartext. By default they are redacted as `********` |
| `-t SECONDS` | SNMP timeout in seconds (default `2`) |
| `-r COUNT` | SNMP retries (default `1`) |
| `-p SECONDS` | Ping timeout in seconds (default `2`) |
| `-P` | Skip ICMP ping and probe SNMP directly |
| `-j COUNT` | Worker concurrency (default `1`) |
| `-m PREFIX` | Minimum CIDR prefix length (default `16`) |
| `-V` | Print `snmpscan.pl: v0.1.0` and exit |
| `-h` | Print usage and exit |

## Input files

Community file (`-S`):

- One community string per line.
- Leading and trailing whitespace is removed. CRLF line endings are accepted.
- Blank lines and lines whose first non-whitespace character is `#` are skipped.

CIDR file (`-C`):

- One IPv4 address or CIDR block per line, for example `192.0.2.0/24` or `192.0.2.10`.
- Leading and trailing whitespace is removed. CRLF line endings are accepted.
- Blank lines and `#` comments are skipped. An inline `#` comment after a CIDR is ignored.
- A line with no prefix length is treated as `/32`.
- Only dotted IPv4 is accepted. IPv6 is rejected.
- The first octet must be 1 through 223.
- Loopback addresses in `127.0.0.0/8` are rejected.
- Multicast (`224.0.0.0/4`) and reserved first octets above 223 are rejected.
- The other octets must be 0 through 255.
- The prefix length must be between `-m` and 32. The default minimum is `/16`, so `/16` is accepted and `/15` is rejected unless you lower `-m`.
- Invalid lines are skipped. With `-v` or `-d` the skip is reported on standard error.
- A line that still fails `Net::Netmask` construction is skipped with a warning on standard error.
- For prefixes shorter than `/31`, the network address and the broadcast address are omitted.
- `/31` keeps both addresses. `/32` keeps the single host address.
- Overlapping blocks are collapsed to a unique address list.

Example `communities.txt`:

```
public
private
```

Example `cidrs.txt`:

```
192.0.2.0/24
198.51.100.10
```

## Output

Successful matches are printed as RFC 4180 CSV on standard output. The first row is a header:

```
ip,snmp_version,community,sysName,sysLocation,sysContact,sysUpTime
```

`snmp_version` is `snmpv2` or `snmpv1`. Fields that contain a comma, a double quote, a carriage return, or a newline are wrapped in double quotes. A double quote inside a field is written as two double quotes.

Rows are sorted numerically by IPv4 address.

By default the community column is redacted as `********`. Pass `-s` to write the matching community string in cleartext.

Progress from `-v` and `-d` is written to standard error. Standard output stays reserved for the CSV header and result rows. Community strings stay redacted in that progress output unless `-s` is set.

Treat community files, and any output produced with `-s`, as credential material.

A host that answers `sysName` but misses a later OID is still recorded. Missing `sysLocation`, `sysContact`, or `sysUpTime` is written as `none found`. After the first successful SNMP match, remaining communities and SNMPv1 are not probed for that host.

## Examples

Dry-run a pair of input files and show the expanded address count:

```
perl snmpscan.pl -n -v -S communities.txt -C cidrs.txt
```

Scan and save CSV. Progress stays on the terminal:

```
perl snmpscan.pl -v -S communities.txt -C cidrs.txt > results.csv
```

Scan hosts that drop ICMP, with shorter timeouts and two workers:

```
perl snmpscan.pl -P -t 1 -r 0 -j 2 -S communities.txt -C cidrs.txt > results.csv
```

Print the version:

```
perl snmpscan.pl -V
```

## Tests

```
perl -cw snmpscan.pl
prove -lv t/
```
