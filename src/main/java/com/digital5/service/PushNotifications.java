package com.digital5.service;

import com.digital5.entity.ProtocolDevice;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.ProtocolDeviceRepository;
import com.google.auth.oauth2.GoogleCredentials;
import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseOptions;
import com.google.firebase.messaging.AndroidConfig;
import com.google.firebase.messaging.AndroidNotification;
import com.google.firebase.messaging.FirebaseMessaging;
import com.google.firebase.messaging.FirebaseMessagingException;
import com.google.firebase.messaging.Message;
import com.google.firebase.messaging.MessagingErrorCode;
import com.google.firebase.messaging.Notification;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionalEventListener;

import java.io.IOException;
import java.util.concurrent.RejectedExecutionException;

@Slf4j
@Service
public class PushNotifications {
    public record MessageQueued(String recipientId) {}

    private final ProtocolDeviceRepository devices;
    private final AccountRepository accounts;
    private final AccountAccessPolicy access;
    private final FirebaseApp app;
    private final ThreadPoolTaskExecutor worker = new ThreadPoolTaskExecutor();

    public PushNotifications(ProtocolDeviceRepository devices, AccountRepository accounts, AccountAccessPolicy access,
                             @Value("${D5_FIREBASE_PROJECT_ID:}") String projectId)
            throws IOException {
        this.devices = devices;
        this.accounts = accounts;
        this.access = access;
        app = projectId.isBlank() ? null : FirebaseApp.initializeApp(FirebaseOptions.builder()
                .setProjectId(projectId)
                .setCredentials(GoogleCredentials.getApplicationDefault())
                .setConnectTimeout(5000)
                .setReadTimeout(5000)
                .build(), "d5-push");
        worker.setMaxPoolSize(2);
        worker.setQueueCapacity(100);
        worker.setThreadNamePrefix("d5-push-");
        worker.initialize();
    }

    @Transactional(rollbackFor = DigitalException.class)
    public void register(String userId, String token) throws DigitalException {
        access.requireUse(accounts.lockByUuid(userId).orElseThrow(AccountAccessPolicy::denied));
        if (app == null) {
            throw new DigitalException(HttpStatus.SERVICE_UNAVAILABLE, "Push notifications are not configured on this server.");
        }
        try {
            if (devices.registerPushToken(userId, token) == 0) {
                throw new DigitalException(HttpStatus.NOT_FOUND, "Messaging device not found.");
            }
        } catch (DataIntegrityViolationException e) {
            throw new DigitalException(HttpStatus.CONFLICT, "This push token is already associated with another account.");
        }
    }

    @TransactionalEventListener
    public void afterMessageQueued(MessageQueued event) {
        if (app == null) return;
        try {
            worker.execute(() -> send(event.recipientId()));
        } catch (RejectedExecutionException e) {
            log.warn("Skipping push notification: delivery queue is full or stopped");
        }
    }

    String activeToken(String recipientId) {
        return accounts.findById(recipientId).filter(access::canUseApp)
                .flatMap(account -> devices.findById(account.getUuid()))
                .map(ProtocolDevice::getPushToken).orElse(null);
    }

    private void send(String recipientId) {
        try {
            String token = activeToken(recipientId);
            if (token == null) return;
            try {
                FirebaseMessaging.getInstance(app).send(message(token));
            } catch (FirebaseMessagingException e) {
                if (e.getMessagingErrorCode() == MessagingErrorCode.UNREGISTERED) {
                    devices.clearPushToken(recipientId, token);
                } else {
                    log.warn("Firebase notification delivery failed: {}", e.getErrorCode());
                }
            }
        } catch (DataAccessException e) {
            log.warn("Could not read or update the recipient's push registration");
        }
    }

    static Message message(String token) {
        return Message.builder()
                .setToken(token)
                .setNotification(Notification.builder().setTitle("D5").setBody("You have a new message").build())
                .setAndroidConfig(AndroidConfig.builder()
                        .setCollapseKey("d5-messages")
                        .setNotification(AndroidNotification.builder().setChannelId("messages").setTag("d5-messages").build())
                        .build())
                .build();
    }

    @PreDestroy
    void shutdown() {
        worker.shutdown();
        if (app != null) app.delete();
    }
}
