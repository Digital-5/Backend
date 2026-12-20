package com.digital5.service;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;

@Configuration(proxyBeanMethods = false)
@EnableScheduling
class PhotoQueueCleanup {
    private final PhotoQueueService queue;

    PhotoQueueCleanup(PhotoQueueService queue) {
        this.queue = queue;
    }

    @Scheduled(fixedDelayString = "${photo.queue.sweep-delay-ms:60000}")
    void sweep() {
        queue.reclaimExpired();
    }
}
