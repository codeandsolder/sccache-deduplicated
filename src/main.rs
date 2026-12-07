// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Match the library crate: native staging futures are instantiated by the
// peer binary too, including its test codegen.
#![recursion_limit = "256"]

extern crate sccache;

#[cfg(feature = "dist-server")]
#[macro_use]
extern crate log;

#[cfg(feature = "dist-server")]
mod peer;

fn main() {
    #[cfg(feature = "dist-server")]
    {
        let mut args = std::env::args_os();
        let executable = args.next();
        if args.next().is_some_and(|argument| argument == "--peer") {
            // SAFETY: fresh executable entry, before resources or threads are created.
            unsafe { peer::main(executable.into_iter().chain(args)) };
        }
    }
    // SAFETY: fresh executable entry, before resources or threads are created.
    unsafe { sccache::main() };
}
