package com.digital5.service;

import com.google.api.client.json.gson.GsonFactory;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.*;

class PushNotificationsTest {
    @Test
    void firebasePayloadContainsOnlyGenericNotificationAndDeliveryOptions() throws Exception {
        String json = GsonFactory.getDefaultInstance().toString(PushNotifications.message("test-token"));
        var payload = new JsonMapper().readTree(json);
        assertEquals(3, payload.size());
        assertEquals("test-token", payload.path("token").asString());
        assertEquals("D5", payload.path("notification").path("title").asString());
        assertEquals("You have a new message", payload.path("notification").path("body").asString());
        assertEquals("messages", payload.path("android").path("notification").path("channel_id").asString());
        assertFalse(payload.has("data"));
    }
}
