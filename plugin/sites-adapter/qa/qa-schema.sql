CREATE TABLE kassentra_c32_qa (
  id INTEGER PRIMARY KEY CHECK(id=1),
  state TEXT NOT NULL CHECK(state IN ('running','passed','failed')),
  report TEXT
);
