/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.internal.tcnative;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Tests for TLS session ticket encryption / decryption via {@link SSLContext#setSessionTicketKeys(long,
 * SessionTicketKey[])}. The session ticket callback derives the HMAC parameters from the {@code hmac_key} of the
 * {@code tcn_ssl_ticket_key_t} that it copied out of the {@code SSLContext}, so a ticket must still be issued and
 * accepted after the keys of the {@code SSLContext} were replaced (and the previous key array was freed).
 */
public class SessionTicketKeyTest extends AbstractNativeTest {

    private static final int BUFFER_SIZE = 64 * 1024;
    private static final int MAX_HANDSHAKE_ROUNDS = 16;
    private static final byte[] EMPTY = new byte[0];

    private static final String CERT = "-----BEGIN CERTIFICATE-----\n" +
            "MIIDCzCCAfOgAwIBAgIUIhkMT+ErpdYbw6yt51RYXIth1gUwDQYJKoZIhvcNAQEL\n" +
            "BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIxNTEzNDI0N1oYDzIxMjYx\n" +
            "MTIxMTM0MjQ3WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB\n" +
            "AQUAA4IBDwAwggEKAoIBAQDGt4bijzeK0Xin8JyHL1d9jY0X7Jjfyl4qsJ/FcBDg\n" +
            "hao3I6TJDQcWnmUNPns1I5Pgu99UlHKX1UluvWVgvgD4AUr1VIVfBqccuJWSco60\n" +
            "KU5OjpykEo500aSFvaP9hDGmb6wEdaArvBtmMcAdGZC9Uu9WhOeyYg1Uh095ovuZ\n" +
            "1kSwUSbt4ZdQonpFKpfqQnK7Jq0qMDWXC8p1b1/CXUdo/xWXx5vkQKTpL5y5W7cG\n" +
            "D9+FL9euQC6zqbiC4DXE5xAdrZWAgZnx08WlKmnysRZr1FBPFRPBkbnJ/HDuo3Cn\n" +
            "vUETlmghVIucw+k7G2GY12eXjObsl/3ksi+cHTRk8h1BAgMBAAGjUzBRMB0GA1Ud\n" +
            "DgQWBBTU/rLY8N32zT7zKDPRDbn270odWjAfBgNVHSMEGDAWgBTU/rLY8N32zT7z\n" +
            "KDPRDbn270odWjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBg\n" +
            "0XKesjMKfIrPL02Urtzm1kb/1TlkIGkiORXqhF1otvW7JL0zcpDmHD3Ua3hQjss1\n" +
            "8xhCR+yO3e45DONRWOToDjGIsCkxktDgOEoxzdl7U1IIOp0jG4bX3y1uqzRDKAWx\n" +
            "jeBJI+EOYhfXrpIHA/Vjl3WgSwsBFnJ+TR+ysLj0MQuHOUeVprN19UrgBn4PFz0L\n" +
            "cLutpBIV2ZFWsk0uTwp+I7jg+OYmUO2C25ens+h9ZZxZiDdy5stm3jUUC1YsAj7t\n" +
            "b6f6S2tpvnc7DWCZffdcH+iZjgrm0HTkncOXat8GJDYjr4azVdzecyA0VXkZZR4U\n" +
            "76XQy0sQNtpjDz1xmwyB\n" +
            "-----END CERTIFICATE-----\n";

    private static final String KEY = "-----BEGIN PRIVATE KEY-----\n" +
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDGt4bijzeK0Xin\n" +
            "8JyHL1d9jY0X7Jjfyl4qsJ/FcBDghao3I6TJDQcWnmUNPns1I5Pgu99UlHKX1Ulu\n" +
            "vWVgvgD4AUr1VIVfBqccuJWSco60KU5OjpykEo500aSFvaP9hDGmb6wEdaArvBtm\n" +
            "McAdGZC9Uu9WhOeyYg1Uh095ovuZ1kSwUSbt4ZdQonpFKpfqQnK7Jq0qMDWXC8p1\n" +
            "b1/CXUdo/xWXx5vkQKTpL5y5W7cGD9+FL9euQC6zqbiC4DXE5xAdrZWAgZnx08Wl\n" +
            "KmnysRZr1FBPFRPBkbnJ/HDuo3CnvUETlmghVIucw+k7G2GY12eXjObsl/3ksi+c\n" +
            "HTRk8h1BAgMBAAECggEAHbD/5Du6dJE6ajtzI+bQt4eOMKgvKmcKHW5RHRbSyr1m\n" +
            "EsGOZmT+LWTC3BD9J1I2zwI7Sx+4JJQfmf6OFn+lVOkaimAT4oAzuYCiBqT7yhMO\n" +
            "6oF4CbLlGrLVVo9goKlfIst2RB9QLKC5ZlJiLmbqv8MT1FVc6kQo0ju6hgXyeohs\n" +
            "SZUBjiseH2M0odUgqLtWHoZOL4luK658HmngK4FjhaSvywyNLDTsmULoD2K+8KNG\n" +
            "+5gUHmU8S0PgtiMYicrg3VpEj9xcW5QTmgYMe4bmloQ8+HdcZEX9GXLxZQfeDK3W\n" +
            "hz3iXw04eddKTzQh2OsR5C437A22xYofTWTblSLKzQKBgQDiV9fkYQHfMXkBLqK1\n" +
            "5MeZdcAk9M/YthOFSQheANFq/KfvaQI/P79qWNCk9npsyStJERl84ZKhFXYcXiJh\n" +
            "1/y8+sVNAb9WqSiPhNYZWjiS/GGwwQkJtnPXTiGxs+YW7heE1dcYPCxqvseHEkle\n" +
            "MIUERV7j0srv9nSyUW8xYCmTLQKBgQDgwQaB9mBhrD3Hds8i3dcp+oJMDqsiHNcM\n" +
            "KhvDx8RQ/psSFeZa8W2sGUNEbm+wifhhpdEEfsZ2b3+7l+Ms3FlsITKzql/Gpeqf\n" +
            "l3Cls9opWSpPzMgn4d2zO1NbGG7aiaUg7D3rl5nMR4nOqP0R1/6NTOIElXYAnFEj\n" +
            "3mWzVakO5QKBgQC/TyIiXT/4x1cQgbtzZIC0m8shMW7wK81KDdWtpqFa/VxwReBp\n" +
            "V1dR6unHVLFbe5lDc9mILR0DXCFtjr8e1jFABfF3yi9Qbz/iNpPD7/b7faiQfkhG\n" +
            "VlmJNPfTvEuRPALS+u+IA2xDeScqanFq1DXJy1yN0aBHvJccFSqXoEDjrQKBgEV6\n" +
            "5qweokUPnjmffQFmWzHbA5THpBfzmndkPRkVFJeFXiMFKiVLJYBifu0UxupofKST\n" +
            "Qj6FgozygyZXGh+wLuTCjo4ESX97o0Ca7HQNWZAWxIHO6MGLjaHu4SH0N7DPhIDd\n" +
            "B3dhcmY4Z12/2BxADa1Y6zZHjic6K8tO4VnDTXQRAoGAPXq1X6lTE5eytX6JdKKK\n" +
            "yzhzoSktchZ2jfrelgx1Vmc4ulTy7hpamUX+DiePlmUvPG6PfdudAkL0itvR2Poz\n" +
            "jOKyMgesC3CfjVrIIA6GxUAXu6GXsvujgXVlkWraKKbuwpGH6m5ZDKmfBDaYsCcm\n" +
            "/rTbbO6XUTabKVWRW+7hfKo=\n" +
            "-----END PRIVATE KEY-----\n";

    private long serverCtx;
    private long clientCtx;
    private long chain;
    private long key;

    @BeforeEach
    public void setUp() throws Exception {
        serverCtx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_SERVER);
        clientCtx = SSLContext.make(SSL.SSL_PROTOCOL_ALL, SSL.SSL_MODE_CLIENT);
        // Stick to TLSv1.2 so the session ticket is part of the handshake itself.
        SSLContext.setOptions(serverCtx, SSL.SSL_OP_NO_TLSv1_3);
        SSLContext.setOptions(clientCtx, SSL.SSL_OP_NO_TLSv1_3);
        // The server uses a self-signed certificate, just accept it.
        SSLContext.setCertVerifyCallback(clientCtx, new CertificateVerifier() {
            @Override
            public int verify(long ssl, byte[][] x509, String authAlgorithm) {
                return CertificateVerifier.X509_V_OK;
            }
        });
        SSLContext.setVerify(clientCtx, SSL.SSL_CVERIFY_NONE, 0);

        long chainBio = newBIO(CERT);
        try {
            chain = SSL.parseX509Chain(chainBio);
        } finally {
            SSL.freeBIO(chainBio);
        }
        long keyBio = newBIO(KEY);
        try {
            key = SSL.parsePrivateKey(keyBio, null);
        } finally {
            SSL.freeBIO(keyBio);
        }
    }

    @AfterEach
    public void tearDown() {
        SSL.freeX509Chain(chain);
        SSL.freePrivateKey(key);
        SSLContext.free(serverCtx);
        SSLContext.free(clientCtx);
    }

    @Test
    public void testSessionResumedWithTicket() throws Exception {
        SSLContext.setSessionTicketKeys(serverCtx, new SessionTicketKey[] { newTicketKey(1) });

        Peer client = fullHandshake();
        try {
            assertEquals(1, SSLContext.sessionTicketKeyNew(serverCtx));

            // Resume the session with the ticket that was encrypted with the current key.
            resumeHandshake(client, true).free();
            assertEquals(1, SSLContext.sessionTicketKeyResume(serverCtx));
            assertEquals(0, SSLContext.sessionTicketKeyRenew(serverCtx));
            assertEquals(0, SSLContext.sessionTicketKeyFail(serverCtx));
        } finally {
            client.free();
        }
    }

    @Test
    public void testSessionResumedAfterTicketKeysRotated() throws Exception {
        SessionTicketKey oldKey = newTicketKey(1);
        SessionTicketKey newKey = newTicketKey(2);
        SSLContext.setSessionTicketKeys(serverCtx, new SessionTicketKey[] { oldKey });

        Peer client = fullHandshake();
        Peer renewedClient = null;
        try {
            assertEquals(1, SSLContext.sessionTicketKeyNew(serverCtx));

            // Replace the keys, this frees the key array that was used when the ticket was issued.
            SSLContext.setSessionTicketKeys(serverCtx, new SessionTicketKey[] { newKey, oldKey });

            // The ticket was encrypted with a key that is no longer the current one, so it must be accepted and
            // renewed with the current key.
            renewedClient = resumeHandshake(client, true);
            assertEquals(1, SSLContext.sessionTicketKeyRenew(serverCtx));
            assertEquals(0, SSLContext.sessionTicketKeyResume(serverCtx));
            assertEquals(0, SSLContext.sessionTicketKeyFail(serverCtx));
            assertTrue(SSLContext.sessionTicketKeyNew(serverCtx) >= 2);

            // Rotate once more, the renewed ticket must now be accepted with the current key.
            SSLContext.setSessionTicketKeys(serverCtx, new SessionTicketKey[] { newKey, oldKey });
            resumeHandshake(renewedClient, true).free();
            assertEquals(1, SSLContext.sessionTicketKeyResume(serverCtx));
            assertEquals(0, SSLContext.sessionTicketKeyFail(serverCtx));

            // Once the original key is gone the original ticket can no longer be decrypted.
            SSLContext.setSessionTicketKeys(serverCtx, new SessionTicketKey[] { newKey });
            resumeHandshake(client, false).free();
            assertEquals(1, SSLContext.sessionTicketKeyFail(serverCtx));
        } finally {
            if (renewedClient != null) {
                renewedClient.free();
            }
            client.free();
        }
    }

    private static SessionTicketKey newTicketKey(int seed) {
        byte[] name = new byte[SessionTicketKey.NAME_SIZE];
        byte[] hmacKey = new byte[SessionTicketKey.HMAC_KEY_SIZE];
        byte[] aesKey = new byte[SessionTicketKey.AES_KEY_SIZE];
        Arrays.fill(name, (byte) seed);
        Arrays.fill(hmacKey, (byte) (seed + 64));
        Arrays.fill(aesKey, (byte) (seed + 128));
        return new SessionTicketKey(name, hmacKey, aesKey);
    }

    /**
     * Does a full handshake and returns the client (which needs to be freed). The client keeps a reference to its
     * {@code SSL_SESSION} so it can be used to resume the session later on.
     */
    private Peer fullHandshake() throws Exception {
        Peer server = new Peer(serverCtx, true);
        Peer client = new Peer(clientCtx, false);
        boolean success = false;
        try {
            SSL.setKeyMaterial(server.ssl, chain, key);
            handshake(client, server);
            assertFalse(SSL.isSessionReused(server.ssl));
            assertFalse(SSL.isSessionReused(client.ssl));
            success = true;
            return client;
        } finally {
            if (!success) {
                client.free();
            }
            server.free();
        }
    }

    /**
     * Does a handshake that tries to resume the {@code SSL_SESSION} of the given client and returns the new client
     * (which needs to be freed).
     */
    private Peer resumeHandshake(Peer previousClient, boolean expectReused) throws Exception {
        long session = SSL.getSession(previousClient.ssl);
        assertNotEquals(0, session);
        assertNotEquals(-1, session);

        Peer server = new Peer(serverCtx, true);
        Peer client = new Peer(clientCtx, false);
        boolean success = false;
        try {
            SSL.setKeyMaterial(server.ssl, chain, key);
            assertTrue(SSL.setSession(client.ssl, session));
            handshake(client, server);
            String counters = "(new: " + SSLContext.sessionTicketKeyNew(serverCtx)
                    + ", resume: " + SSLContext.sessionTicketKeyResume(serverCtx)
                    + ", renew: " + SSLContext.sessionTicketKeyRenew(serverCtx)
                    + ", fail: " + SSLContext.sessionTicketKeyFail(serverCtx) + ")";
            assertEquals(expectReused, SSL.isSessionReused(server.ssl), "server session reused " + counters);
            assertEquals(expectReused, SSL.isSessionReused(client.ssl), "client session reused " + counters);
            success = true;
            return client;
        } finally {
            if (!success) {
                client.free();
            }
            server.free();
        }
    }

    private static void handshake(Peer client, Peer server) throws Exception {
        byte[] clientOut = client.handshake(EMPTY);
        byte[] serverOut = EMPTY;
        for (int i = 0; i < MAX_HANDSHAKE_ROUNDS; i++) {
            serverOut = server.handshake(clientOut);
            clientOut = client.handshake(serverOut);
            if (clientOut.length == 0 && serverOut.length == 0
                    && SSL.isInInit(client.ssl) == 0 && SSL.isInInit(server.ssl) == 0) {
                return;
            }
        }
        fail("Handshake did not complete");
    }

    private static long newBIO(String pem) throws Exception {
        byte[] bytes = pem.getBytes(Charset.forName("US-ASCII"));
        ByteBuffer buffer = ByteBuffer.allocateDirect(bytes.length);
        buffer.put(bytes);
        long bio = SSL.newMemBIO();
        if (SSL.bioWrite(bio, Buffer.address(buffer), bytes.length) != bytes.length) {
            SSL.freeBIO(bio);
            fail("Unable to write PEM to BIO");
        }
        return bio;
    }

    private static final class Peer {
        final long ssl;
        final long bio;
        final ByteBuffer buffer = ByteBuffer.allocateDirect(BUFFER_SIZE);
        final long bufferAddress = Buffer.address(buffer);

        Peer(long ctx, boolean server) throws Exception {
            ssl = SSL.newSSL(ctx, server);
            bio = SSL.bioNewByteBuffer(ssl, BUFFER_SIZE);
        }

        /**
         * Feed the bytes received from the remote peer and drive the handshake. Returns the bytes that need to be
         * sent to the remote peer.
         */
        byte[] handshake(byte[] in) throws Exception {
            if (in.length > 0) {
                buffer.clear();
                buffer.put(in);
                SSL.bioSetByteBuffer(bio, bufferAddress, in.length, false);
                try {
                    checkResult(SSL.doHandshake(ssl));
                    assertEquals(0, SSL.bioLengthByteBuffer(bio), "Not all handshake bytes were consumed");
                } finally {
                    SSL.bioClearByteBuffer(bio);
                }
            }

            int produced;
            SSL.bioSetByteBuffer(bio, bufferAddress, BUFFER_SIZE, true);
            try {
                SSL.bioFlushByteBuffer(bio);
                checkResult(SSL.doHandshake(ssl));
                produced = BUFFER_SIZE - SSL.bioLengthByteBuffer(bio);
            } finally {
                SSL.bioClearByteBuffer(bio);
            }
            byte[] out = new byte[produced];
            buffer.clear();
            buffer.get(out);
            return out;
        }

        private void checkResult(int result) {
            if (result <= 0) {
                int error = SSL.getError(ssl, result);
                if (error != SSL.SSL_ERROR_WANT_READ && error != SSL.SSL_ERROR_WANT_WRITE) {
                    fail("Handshake failed with error " + error + ": " + SSL.getLastError());
                }
            }
        }

        void free() {
            if (SSL.isInInit(ssl) == 0) {
                // Shutdown cleanly as otherwise OpenSSL marks the session as not resumable once the SSL is freed.
                SSL.shutdownSSL(ssl);
            }
            // This also frees the BIO.
            SSL.freeSSL(ssl);
        }
    }
}
