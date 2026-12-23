package com.digital5.data.models;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import com.digital5.data.models.ProtocolWire.EcPreKey;
import com.digital5.data.models.ProtocolWire.SignedKemPreKey;
import lombok.Getter;

import java.util.List;

@Getter
public class RegisterModel {

    private String inviteCode;

    private String registrationId;

    @NotNull
    @NotBlank
    private String username;

    @NotNull
    @NotBlank
    private String identityKey;

    private String preKey;

    private String preKeySignature;

    private String kemKey;

    private String keyKemSignature;

    @Valid
    private ProtocolWire.SignedEcPreKey signedPreKey;
    @Valid
    private ProtocolWire.KemPreKey kemPreKey;
    @Size(max = 100)
    private List<@NotNull @Valid EcPreKey> oneTimePreKeys;
    @Size(max = 100)
    private List<@NotNull @Valid SignedKemPreKey> oneTimeKemPreKeys;
}
