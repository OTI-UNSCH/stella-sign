use sign_domain::ports::Clock;

/// System clock (year in local time, like Python's `datetime.now()`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        jiff::Timestamp::now().as_second()
    }
    fn current_year(&self) -> i32 {
        i32::from(jiff::Zoned::now().year())
    }
}
