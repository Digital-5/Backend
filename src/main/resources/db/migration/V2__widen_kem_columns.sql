-- Each 1568-byte KEM key is stored as hexadecimal text.
ALTER TABLE keys ALTER COLUMN kemkey SET DATA TYPE VARCHAR(3136);
ALTER TABLE onetimes ALTER COLUMN onetimekem SET DATA TYPE VARCHAR(3136);
