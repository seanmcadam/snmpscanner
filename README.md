# snmpscanner

`snmpscan.pl` scans IPv4 ranges for SNMP agents. It reads community strings and CIDR blocks from two files, pings each address, then tries SNMPv2 followed by SNMPv1. Hosts that answer are written as CSV on standard output.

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

ICMP ping uses a raw socket. On many systems that requires root or `CAP_NET_RAW`. If ping cannot run, every host is skipped.

## Usage

```
snmpscan.pl -S <community-file> -C <cidr-file> [options]
```

`-S` and `-C` are required unless you pass `-h` or `-V`.

| Flag | Meaning |
| --- | --- |
| `-C FILE` | File of IPv4 CIDR blocks or host addresses to scan |
| `-S FILE` | File of SNMP community strings, one per line |
| `-v` | Verbose progress on standard output |
| `-d` | Debug progress on standard output |
| `-n` | Dry run: load and expand the input files, then exit without pinging or querying SNMP |
| `-s` | Show community strings in cleartext. By default they are redacted as `********` |
| `-t SECONDS` | SNMP timeout in seconds (default `2`) |
| `-r COUNT` | SNMP retries (default `1`) |
| `-p SECONDS` | Ping timeout in seconds (default `2`) |
| `-j COUNT` | Worker concurrency (default `1`) |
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
- The first octet must be 1 through 238.
- The other octets must be 0 through 255.
- The prefix length must be 17 through 32. `/16` and larger networks are rejected.
- IPv6 is rejected.
- Invalid lines are skipped. With `-v` or `-d` the skip is reported on standard output.
- A line that still fails `Net::Netmask` construction is skipped with a warning on standard error.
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

Successful matches are printed as CSV with no header row:

```
ip,snmp_version,community,sysName,sysLocation,sysContact
```

`snmp_version` is `snmpv2` or `snmpv1`. Fields are joined with commas and are not quoted. `sysUpTime` is queried and discarded.

By default the community column is redacted as `********`. Pass `-s` to write the matching community string in cleartext.

Progress from `-v` and `-d` is also written to standard output, ahead of the CSV rows. Redirect or filter that stream if you need CSV alone. Community strings stay redacted in that progress output unless `-s` is set.

Treat community files, and any output produced with `-s`, as credential material.

A host that answers `sysName` but misses a later OID is still recorded. Missing `sysLocation` or `sysContact` is written as `none found`. After the first successful SNMP match, remaining communities and SNMPv1 are not probed for that host.

## Examples

Dry-run a pair of input files and show the expanded address count:

```
perl snmpscan.pl -n -v -S communities.txt -C cidrs.txt
```

Scan and save CSV, sending progress to the terminal:

```
perl snmpscan.pl -v -S communities.txt -C cidrs.txt > results.csv
```

Scan with shorter timeouts, two workers, and cleartext communities:

```
perl snmpscan.pl -s -t 1 -r 0 -p 1 -j 2 -S communities.txt -C cidrs.txt > results.csv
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
