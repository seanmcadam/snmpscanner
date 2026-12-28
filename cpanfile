requires 'perl', '5.010001';

requires 'Getopt::Std';
requires 'Net::Netmask';
requires 'Net::Ping';
requires 'Net::SNMP';
requires 'Readonly';

on 'test' => sub {
    requires 'Test::More', '0.98';
};
