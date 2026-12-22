-- Existing uploads were accepted immediately, before descriptor admission was tracked.
ALTER TABLE photo_transfer ADD COLUMN staged BOOLEAN DEFAULT FALSE NOT NULL;
