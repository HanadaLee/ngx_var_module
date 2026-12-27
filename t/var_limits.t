#!/usr/bin/perl

# Regression tests for variable output length limits.

use warnings;
use strict;

use Test::More;

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Test::Nginx::Stream qw/ stream /;


my $source = 'x' x 1024;
my $repeat_count = 2049;
my $repeat_length = length($source) * $repeat_count;
my $round_length = 2050;

my $t = Test::Nginx->new()
    ->has(qw/http stream stream_return ngx_var_module/)
    ->plan(2);

my $config = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;

        var $repeat_source set %%SOURCE%%;
        var $repeat_large repeat $repeat_source 2049;
        var $repeat_length len $repeat_large;
        var $round_large round 1 2048;
        var $round_length len $round_large;
        var $base64url base64url_encode "hello?";

        location / {
            return 200 '$repeat_length|$round_length|$base64url';
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen 127.0.0.1:8081;

        var $repeat_source set %%SOURCE%%;
        var $repeat_large repeat $repeat_source 2049;
        var $repeat_length len $repeat_large;
        var $round_large round 1 2048;
        var $round_length len $round_large;
        var $base64url base64url_encode "hello?";

        return '$repeat_length|$round_length|$base64url';
    }
}

EOF

$config =~ s/%%SOURCE%%/$source/g;
$t->write_file_expand('nginx.conf', $config);
$t->run();

my $expected = "$repeat_length|$round_length|aGVsbG8_";
is(http_content(http_get('/')), $expected,
   'HTTP repeat and round use the natural output limit');
is(stream('127.0.0.1:' . port(8081))->read(), $expected,
   'Stream repeat and round use the natural output limit');

$t->stop();
