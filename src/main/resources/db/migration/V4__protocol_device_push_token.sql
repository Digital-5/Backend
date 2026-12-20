ALTER TABLE protocol_device ADD COLUMN push_token VARCHAR(512);
ALTER TABLE protocol_device ADD CONSTRAINT protocol_device_push_token_key UNIQUE (push_token);
