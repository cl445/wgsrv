use crate::Result;
use crate::protocol::read_block;
use std::io::{self, BufRead, Write};

pub trait Prompt {
    fn confirm(&mut self, question: &str) -> bool;
    fn read_block(&mut self) -> Result<String>;
    fn say(&mut self, text: &str);
}

pub struct Terminal;

impl Prompt for Terminal {
    fn confirm(&mut self, question: &str) -> bool {
        confirm_from(&mut io::stdin().lock(), &mut io::stdout(), question)
    }

    fn read_block(&mut self) -> Result<String> {
        Ok(read_block(&mut io::stdin().lock())?)
    }

    fn say(&mut self, text: &str) {
        println!("{}", text);
    }
}

fn confirm_from(reader: &mut impl BufRead, writer: &mut impl Write, question: &str) -> bool {
    loop {
        let _ = write!(writer, "{} [y/n] ", question);
        let _ = writer.flush();
        let mut input = String::new();
        match reader.read_line(&mut input) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        match input.trim().to_lowercase().as_str() {
            "y" | "yes" => return true,
            "n" | "no" => return false,
            _ => {}
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::Cursor;

    #[derive(Default)]
    pub struct Scripted {
        pub answers: VecDeque<bool>,
        pub blocks: VecDeque<String>,
        pub output: Vec<String>,
    }

    impl Scripted {
        pub fn answering(answers: &[bool]) -> Self {
            Self {
                answers: answers.iter().copied().collect(),
                ..Default::default()
            }
        }
    }

    impl Prompt for Scripted {
        fn confirm(&mut self, question: &str) -> bool {
            self.output.push(question.to_string());
            self.answers.pop_front().unwrap_or(false)
        }

        fn read_block(&mut self) -> Result<String> {
            self.blocks.pop_front().ok_or_else(|| "no block".into())
        }

        fn say(&mut self, text: &str) {
            self.output.push(text.to_string());
        }
    }

    fn confirm(input: &str) -> bool {
        confirm_from(&mut Cursor::new(input), &mut Vec::new(), "Register?")
    }

    #[test]
    fn skips_blank_lines_and_unrelated_input() {
        assert!(confirm("\n  \nName: laptop\ny\n"));
        assert!(!confirm("\nno\n"));
    }

    #[test]
    fn declines_on_end_of_input() {
        assert!(!confirm(""));
    }
}
