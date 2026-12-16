package Cpanel::SSL::Auto::Provider::ZeroTrustSSL;

# ==============================================================================
# ZeroTrustSSL AutoSSL Provider for cPanel (zerotrustssl.org)
# 2-Phase Simultaneous Dual-Signature Co-Minting (/api/comint/init -> /finalize)
# Uses IP2 0-RTT AEAD UDP Transport (443/7777) via /usr/local/bin/zerotrustssl -ip2-rpc
# Anchored to RFC 9460 HTTPS key65280 with 72-Hour Micro-Epoch Lifespans.
# ==============================================================================

use strict;
use warnings;
use parent 'Cpanel::SSL::Auto::Provider';

use Digest::SHA qw(sha256 sha256_hex);
use File::Path qw(make_path);
use HTTP::Tiny;
use IPC::Open2 qw(open2);
use JSON ();
use MIME::Base64 qw(decode_base64 encode_base64);

sub new {
    my ( $class, %opts ) = @_;
    my $self = $class->SUPER::new(%opts);
    $self->{'acme_url'}  = $ENV{'ZEROTRUST_ACME_URL'}  || 'https://acme.zerotrustssl.org';
    $self->{'keys_dir'}  = $ENV{'ZEROTRUST_KEYS_DIR'}  || '/var/cpanel/zerotrustssl/keys';
    $self->{'transport'} = lc( $ENV{'ZEROTRUST_TRANSPORT'} || 'auto' );
    $self->{'ip2_cli'}   = $ENV{'ZEROTRUST_IP2_CLI'}   || '/usr/local/bin/zerotrustssl';
    return $self;
}

sub get_name {
    return 'ZeroTrustSSL';
}

sub _spki_sha256 {
    my ($pub_pem) = @_;
    $pub_pem =~ s/-----(?:BEGIN|END) PUBLIC KEY-----|\s+//g;
    my $der = decode_base64($pub_pem);
    return sha256_hex($der);
}

sub _ensure_owner_key {
    my ( $self, $domain ) = @_;
    my $keys_dir = $self->{'keys_dir'};
    if ( !-d $keys_dir ) {
        make_path( $keys_dir, { mode => 0700 } );
    }
    chmod 0700, $keys_dir;

    ( my $clean = $domain ) =~ s/[^a-zA-Z0-9.-]/_/g;
    my $key_path = "$keys_dir/${clean}_sovereign.key";
    my $doc_path = "$keys_dir/../DNS_SETUP_${clean}.txt";

    my $is_new = 0;
    if ( !-f $key_path ) {
        $is_new = 1;
        system( 'openssl', 'ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', $key_path ) == 0
          or die "Failed to generate Sovereign Owner Key for $domain";
        chmod 0600, $key_path;
    }

    my $owner_pub_pem = '';
    open( my $pub_fh, '-|', 'openssl', 'pkey', '-in', $key_path, '-pubout' )
      or die "Failed to extract owner public key: $!";
    {
        local $/;
        $owner_pub_pem = <$pub_fh>;
    }
    close($pub_fh);

    my $owner_q_hex = _spki_sha256($owner_pub_pem);

    if ( $is_new || !-f $doc_path ) {
        if ( open( my $dfh, '>', $doc_path ) ) {
            print {$dfh} "Domain: $domain\nSovereign Key (Q): $owner_q_hex\n";
            print {$dfh} "RFC 9460 HTTPS Record (if sTLD, use ${domain}.com): alpn=\"h2,h3\" ipv4hint=\"<YOUR_SERVER_IP>\" key65280=\"$owner_q_hex\"\n";
            close($dfh);
        }
    }

    return ( $key_path, $owner_pub_pem, $owner_q_hex );
}

sub _csr_spki_sha256 {
    my ($csr_pem) = @_;
    my ( $out_fh, $in_fh );
    my $pid = open2( $out_fh, $in_fh, 'openssl', 'req', '-pubkey', '-noout' );
    print {$in_fh} $csr_pem;
    close($in_fh);
    local $/;
    my $pub_pem = <$out_fh>;
    close($out_fh);
    waitpid( $pid, 0 );
    return _spki_sha256($pub_pem);
}

sub _sign_mold {
    my ( $key_path, $mold_raw ) = @_;
    my ( $out_fh, $in_fh );
    my $pid = open2( $out_fh, $in_fh, 'openssl', 'dgst', '-sha256', '-sign', $key_path );
    binmode($in_fh);
    binmode($out_fh);
    print {$in_fh} 'ZTCRT-MOLD-v2|' . $mold_raw;
    close($in_fh);
    local $/;
    my $sig = <$out_fh>;
    close($out_fh);
    waitpid( $pid, 0 );
    return encode_base64( $sig, '' );
}

sub _post_authority_rpc {
    my ( $self, $action, $payload ) = @_;
    my $cli = $self->{'ip2_cli'};

    if ( $self->{'transport'} ne 'https' && -x $cli ) {
        my ( $out_fh, $in_fh );
        my $pid = open2(
            $out_fh,
            $in_fh,
            $cli,
            '-ip2-rpc',
            '-acme-url', $self->{'acme_url'},
            '-transport', $self->{'transport'},
            '-action', $action,
        );
        binmode($in_fh);
        binmode($out_fh);
        print {$in_fh} JSON::encode_json($payload);
        close($in_fh);
        local $/;
        my $raw = <$out_fh>;
        close($out_fh);
        waitpid( $pid, 0 );

        if ( defined $raw && $raw =~ /\{/ ) {
            my $resp = eval { JSON::decode_json($raw) };
            if ( ref($resp) eq 'HASH' && defined $resp->{'statusCode'} ) {
                return (
                    int( $resp->{'statusCode'} ) == 200,
                    $resp->{'body'} || {},
                );
            }
        }
        return ( 0, {} ) if $self->{'transport'} eq 'ip2';
    }

    my $http = HTTP::Tiny->new( 'timeout' => 30 );
    my $res  = $http->post(
        "$self->{'acme_url'}/api/$action",
        {
            'headers' => { 'Content-Type' => 'application/json' },
            'content' => JSON::encode_json($payload),
        }
    );
    return ( 0, {} ) unless $res->{'success'};
    my $body = eval { JSON::decode_json( $res->{'content'} ) };
    return ( ref($body) eq 'HASH', $body || {} );
}

sub request_certificates_for_domains {
    my ( $self, @domains ) = @_;
    my @issued;

    for my $domain (@domains) {
        # Ephemeral Key & CSR generated by cPanel AutoSSL pipeline
        my ( $privkey, $csr ) = $self->generate_key_and_csr($domain);
        my ( $owner_key_path, $owner_pub_pem, $owner_q_hex ) = $self->_ensure_owner_key($domain);
        my $node_q_hex = _csr_spki_sha256($csr);

        # Random 32-byte pre-commit secret
        my $reveal_bin = '';
        if ( open( my $rfh, '<:raw', '/dev/urandom' ) ) {
            read( $rfh, $reveal_bin, 32 );
            close($rfh);
        }
        my $owner_commit = length($reveal_bin) ? sha256_hex($reveal_bin) : '';
        my $reveal_hex   = length($reveal_bin) ? unpack( 'H*', $reveal_bin ) : '';

        my ( $init_ok, $init_data ) = $self->_post_authority_rpc(
            'comint/init',
            {
                'domain'       => $domain,
                'csr'          => $csr,
                'ownerPubPem'  => $owner_pub_pem,
                'ownerCommit'  => $owner_commit,
                'days'         => 3,
                'capabilities' => ['*'],
            }
        );

        next unless $init_ok;
        next unless $init_data->{'sessionId'} && $init_data->{'moldBase64'} && $init_data->{'moldHash'};

        my $mold_raw      = decode_base64( $init_data->{'moldBase64'} );
        my $expected_hash = sha256_hex( 'ZTCRT-MOLD-v2|' . $mold_raw );
        next unless lc($expected_hash) eq lc( $init_data->{'moldHash'} );

        my $mold = JSON::decode_json($mold_raw);
        next unless lc( $mold->{'domain'} // '' ) eq lc($domain);
        next unless lc( $mold->{'ownerSpkiSha256'} // '' ) eq lc($owner_q_hex);
        next unless lc( $mold->{'nodeSpkiSha256'} // '' ) eq lc($node_q_hex);

        my $owner_sig = _sign_mold( $owner_key_path, $mold_raw );

        my ( $fin_ok, $data ) = $self->_post_authority_rpc(
            'comint/finalize',
            {
                'sessionId'         => $init_data->{'sessionId'},
                'ownerSig'          => $owner_sig,
                'ownerCommitReveal' => $reveal_hex,
            }
        );

        if ($fin_ok) {
            push @issued, {
                'domain'      => $domain,
                'certificate' => $data->{'certificate'},
                'fullchain'   => $data->{'fullchain'},
                'key'         => $privkey,
                'ztcrt'       => $data->{'ztcrtJson'},
            };
        }
    }

    return @issued;
}

1;
