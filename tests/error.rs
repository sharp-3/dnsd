use dnsd::{Error, Status};

#[test]
fn merge() {
    assert_eq!(Status::Ok, Status::Ok.merge(Status::Ok));
    assert_eq!(Status::NameTooLong, Status::Ok.merge(Status::NameTooLong));
    assert_eq!(Status::NameTooLong, Status::NameTooLong.merge(Status::Ok));
}

#[test]
fn of_name_len() {
    assert_eq!(Status::Ok, Status::of_name_len(255));
    assert_eq!(Status::NameTooLong, Status::of_name_len(256));
}

#[test]
fn messages_are_distinct() {
    let all = [
        Error::Truncated,
        Error::NameBadPointer,
        Error::NameReservedLabel,
        Error::BadRdata,
        Error::NameLabelTooLong,
        Error::BadText,
        Error::NameCompressed,
        Error::NoSpace,
        Error::NameTruncated,
        Error::NameTrailingData,
    ];
    let mut msgs: Vec<String> = all.iter().map(ToString::to_string).collect();
    msgs.push(Status::Ok.to_string());
    msgs.push(Status::NameTooLong.to_string());
    let n = msgs.len();
    msgs.sort();
    msgs.dedup();
    assert_eq!(n, msgs.len());
}
