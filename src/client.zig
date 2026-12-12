const std = @import("std");

pub fn main(init: std.process.Init) !u8 {
    return @import("app.zig").main(init, .client);
}
