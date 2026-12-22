-- Backfill each V11 row and issue a fresh ID on every new request, even for the same pair.
ALTER TABLE delivery_request ADD COLUMN request_id UUID DEFAULT gen_random_uuid() NOT NULL UNIQUE;
