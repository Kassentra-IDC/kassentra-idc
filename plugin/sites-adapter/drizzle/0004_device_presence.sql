-- Contacts are keyed to the current credential generation, never to a caller owner.
CREATE TABLE stage1b_device_presence (
 device TEXT NOT NULL, generation INTEGER NOT NULL,
 last_contact_ms INTEGER NOT NULL CHECK(last_contact_ms>=0),
 PRIMARY KEY(device,generation)
);
