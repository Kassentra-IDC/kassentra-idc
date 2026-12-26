use idc_agent::proc::ring::Ring;

#[test]
fn keeps_last_bytes_and_reports_dropped_range() {
    let mut r = Ring::new(10);
    r.push(b"0123456789");
    assert_eq!(r.written(), 10);
    let s = r.read_from(0, 100);
    assert_eq!(s.data, b"0123456789");
    assert_eq!(s.next_offset, 10);
    assert!(s.dropped_from.is_none());

    r.push(b"abcdefghij");
    assert_eq!(r.written(), 20);
    let s = r.read_from(0, 100);
    assert_eq!(s.data, b"abcdefghij");
    assert_eq!(s.dropped_from, Some(0));
    assert_eq!(s.dropped_to, Some(10));
    assert_eq!(s.next_offset, 20);
}

#[test]
fn reads_from_middle_offset() {
    let mut r = Ring::new(100);
    r.push(b"hello world");
    let s = r.read_from(6, 5);
    assert_eq!(s.data, b"world");
    assert_eq!(s.next_offset, 11);
}

#[test]
fn offset_beyond_end_returns_empty() {
    let mut r = Ring::new(100);
    r.push(b"abc");
    let s = r.read_from(10, 10);
    assert!(s.data.is_empty());
    assert_eq!(s.next_offset, 3);
}

#[test]
fn push_larger_than_capacity_keeps_tail() {
    let mut r = Ring::new(4);
    r.push(b"abcdefgh");
    assert_eq!(r.written(), 8);
    let s = r.read_from(0, 100);
    assert_eq!(s.data, b"efgh");
    assert_eq!(s.dropped_from, Some(0));
    assert_eq!(s.dropped_to, Some(4));
    assert_eq!(s.next_offset, 8);
}

#[test]
fn zero_capacity_keeps_nothing() {
    let mut r = Ring::new(0);
    r.push(b"abc");
    assert_eq!(r.written(), 3);
    let s = r.read_from(0, 10);
    assert!(s.data.is_empty());
    assert_eq!(s.next_offset, 3);
}
