package com.digital5.data;

public enum AccountStatus {

    UNVERIFIED(0),
    VERIFIED(1),
    DELETED(2),
    SUSPENDED(3);

    private final short code;

    AccountStatus(int code) {
        this.code = (short) code;
    }

    public short toShort() {
        return code;
    }

    public static AccountStatus fromShort(short value) {
        for (AccountStatus status : AccountStatus.values()) {
            if (status.code == value) {
                return status;
            }
        }
        throw new IllegalArgumentException("Unknown AccountStatus value: " + value);
    }
}
