/*
 * Copyright 2026 - 2026 Anton Tananaev (anton@traccar.org)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.traccar.protocol;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.handler.codec.http.DefaultFullHttpRequest;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;
import org.traccar.Protocol;
import org.traccar.config.Keys;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import java.io.StringReader;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class TraceOneProtocolDecoder extends OsmAndProtocolDecoder {

    private static final byte[] MAGIC = {'U', 'I'};
    private static final byte VERSION = 1;
    private static final int HEADER_LENGTH = 24;
    private static final int NONCE_LENGTH = 12;
    private static final int TAG_LENGTH = 16;
    private static final int MAX_PACKET_LENGTH = 512;
    private static final long TIMESTAMP_WINDOW = 120_000;

    private final Map<Integer, byte[]> keys = new ConcurrentHashMap<>();

    public TraceOneProtocolDecoder(Protocol protocol) {
        super(protocol);
    }

    @Override
    protected void init() {
        super.init();
        String path = getConfig().getString(Keys.PROTOCOL_CONFIG.withPrefix(getProtocolName()));
        if (path == null || path.isEmpty()) {
            return;
        }
        try {
            JsonObject root = Json.createReader(new StringReader(Files.readString(Path.of(path)))).readObject();
            for (var entry : root.entrySet()) {
                int keyId = Integer.parseInt(entry.getKey());
                JsonObject item = entry.getValue().asJsonObject();
                keys.put(keyId, Base64.getDecoder().decode(item.getString("key")));
            }
        } catch (Exception error) {
            throw new RuntimeException("Failed to load TraceOne keys from " + path, error);
        }
    }

    @Override
    protected Object decode(Channel channel, SocketAddress remoteAddress, Object msg) throws Exception {

        ByteBuf buf = (ByteBuf) msg;
        byte[] data = new byte[buf.readableBytes()];
        buf.getBytes(buf.readerIndex(), data);

        if (data.length < HEADER_LENGTH + TAG_LENGTH + 1 || data.length > MAX_PACKET_LENGTH) {
            return null;
        }
        if (data[0] != MAGIC[0] || data[1] != MAGIC[1] || data[2] != VERSION) {
            return null;
        }

        int keyId = Byte.toUnsignedInt(data[3]);
        byte[] key = keys.get(keyId);
        if (key == null || key.length != 32) {
            return null;
        }

        long timestamp = 0;
        for (int i = 4; i < 12; i++) {
            timestamp = (timestamp << 8) | (data[i] & 0xffL);
        }
        if (Math.abs(System.currentTimeMillis() - timestamp) > TIMESTAMP_WINDOW) {
            return null;
        }
        byte[] nonce = Arrays.copyOfRange(data, 12, 12 + NONCE_LENGTH);
        byte[] ciphertext = Arrays.copyOfRange(data, HEADER_LENGTH, data.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_LENGTH * 8, nonce));
        cipher.updateAAD(Arrays.copyOfRange(data, 0, HEADER_LENGTH));
        String query = new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);

        DefaultFullHttpRequest request = new DefaultFullHttpRequest(
                HttpVersion.HTTP_1_1, HttpMethod.GET, "/?" + query, Unpooled.EMPTY_BUFFER);
        return super.decode(channel, remoteAddress, request);
    }

    @Override
    public void sendResponse(Channel channel, HttpResponseStatus status, ByteBuf buf) {
    }

}
