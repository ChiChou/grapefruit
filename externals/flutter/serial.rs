struct SerialScope;

impl SerialScope {
    fn spawn(&self, task: impl FnOnce()) { task(); }
}

fn serial_scope(task: impl FnOnce(&SerialScope)) { task(&SerialScope); }
