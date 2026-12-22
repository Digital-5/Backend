package com.digital5.data.models;

public final class AdmissionWire {
    private AdmissionWire() {}

    public enum Mode { GRACE, ENFORCED }

    public record Access(short status, boolean canUseApp, boolean canClaimInvite, boolean canInvite, Mode mode) {}

    // MVC diagnostics can format request and response objects via toString().
    public record Invite(String inviteCode, long expiresAt, String revocationSecret) {
        @Override public String toString() { return "Invite[redacted]"; }
    }
    public record Claim(String inviteCode) {
        @Override public String toString() { return "Claim[redacted]"; }
    }
    public record Revoke(String revocationSecret) {
        @Override public String toString() { return "Revoke[redacted]"; }
    }
}
