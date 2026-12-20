package com.digital5.data;

import org.json.simple.JSONObject;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import java.util.LinkedHashMap;
import java.util.Map;

public class ErrorResponse {

    private String message;
    private HttpStatus status;
    private String code;

    public ErrorResponse(HttpStatus status, String message) {
        this(status, null, message);
    }

    public ErrorResponse(HttpStatus status, String code, String message) {
        this.status = status;
        this.code = code;
        this.message = message;
    }

    public String toJsonString() {
        JSONObject jsonObject = new JSONObject();
        jsonObject.put("message", message);
        jsonObject.put("status", status.toString());
        if (code != null) {
            jsonObject.put("code", code);
        }
        return jsonObject.toJSONString();
    }

    public ResponseEntity<Map<String, String>> toResponseEntity() {
        // A map, not a String: Spring would encode a String body as a JSON string literal
        // for clients that accept JSON, hiding the fields.
        Map<String, String> body = new LinkedHashMap<>();
        body.put("message", message);
        body.put("status", status.toString());
        if (code != null) {
            body.put("code", code);
        }
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(body);
    }

}