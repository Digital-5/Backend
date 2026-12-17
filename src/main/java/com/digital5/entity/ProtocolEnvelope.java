package com.digital5.entity;

import com.digital5.data.models.ProtocolWire.Envelope;
import com.digital5.data.models.ProtocolWire.MessageType;
import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.NoArgsConstructor;

import static com.digital5.data.models.ProtocolWire.DEVICE_ID;
import static com.digital5.data.models.ProtocolWire.MAX_CONTENT;

@Entity
@Table(indexes = @Index(columnList = "recipient_user_id,id"))
@AllArgsConstructor
@NoArgsConstructor
public class ProtocolEnvelope {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(nullable = false)
    private String senderUserId;
    @Column(name = "recipient_user_id", nullable = false)
    private String recipientUserId;
    @Column(nullable = false)
    @Enumerated(EnumType.STRING)
    private MessageType type;
    @Column(nullable = false, length = MAX_CONTENT)
    private String content;

    public Envelope toWire() {
        return new Envelope(id, senderUserId, DEVICE_ID, recipientUserId, DEVICE_ID, type, content);
    }
}
