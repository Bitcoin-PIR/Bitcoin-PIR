//! `oramctl`: the command-line front of [`bitcoinpir_oram::ctl`].

fn main() -> bitcoinpir_oram::Result<()> {
    bitcoinpir_oram::ctl::run(std::env::args_os())
}
