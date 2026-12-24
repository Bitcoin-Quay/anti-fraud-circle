//! What a run saw, step by step, and how that is written to `RESULTS.md`.

use std::error::Error;
use std::fmt::{self, Display, Write};

/// Ends a part of the run. The step that failed is already in the report.
#[derive(Debug)]
pub struct Stopped;

#[derive(Debug, Default)]
pub struct Report {
    facts: Vec<(&'static str, String)>,
    parts: Vec<Part>,
}

#[derive(Debug)]
struct Part {
    title: &'static str,
    steps: Vec<Step>,
    /// It ran to its end and every step passed.
    passed: bool,
}

#[derive(Debug)]
struct Step {
    passed: bool,
    expected: &'static str,
    seen: String,
}

impl Report {
    /// Something about the run that can not fail.
    pub fn fact(&mut self, name: &'static str, value: impl Display) {
        println!("{name}: {value}");
        self.facts.push((name, value.to_string()));
    }

    pub fn start_part(&mut self, title: &'static str) {
        println!("\n{title}");
        self.parts.push(Part {
            title,
            steps: Vec::new(),
            passed: false,
        });
    }

    /// Call this only when the part has run to its end.
    pub fn finish_part(&mut self) {
        if let Some(part) = self.parts.last_mut() {
            part.passed = !part.steps.is_empty() && part.steps.iter().all(|step| step.passed);
        }
    }

    /// Records a step. A failed step ends the part.
    pub fn check(
        &mut self,
        expected: &'static str,
        passed: bool,
        seen: impl Display,
    ) -> Result<(), Stopped> {
        let step = Step {
            passed,
            expected,
            seen: seen.to_string(),
        };
        println!("  {}: {} ({})", mark(passed), step.expected, step.seen);
        if let Some(part) = self.parts.last_mut() {
            part.steps.push(step);
        }
        if passed { Ok(()) } else { Err(Stopped) }
    }

    /// Takes the value out of a result. An error is a failed step.
    pub fn need<T, E: Into<Box<dyn Error>>>(
        &mut self,
        doing: &'static str,
        result: Result<T, E>,
    ) -> Result<T, Stopped> {
        result.map_err(|error| {
            let error: Box<dyn Error> = error.into();
            let _ = self.check(doing, false, format!("error: {error}"));
            Stopped
        })
    }

    /// Whether every part of the run passed.
    pub fn passed(&self) -> bool {
        !self.parts.is_empty() && self.parts.iter().all(|part| part.passed)
    }

    pub fn to_markdown(&self) -> String {
        self.write_markdown().expect("a string takes any text")
    }

    fn write_markdown(&self) -> Result<String, fmt::Error> {
        let mut text = String::from(
            "# Regtest drill results\n\n\
             Written by `regtest-drill` from what a node answered. Do not edit it by hand.\n\n",
        );
        writeln!(text, "- result: **{}**", mark(self.passed()))?;
        for (name, value) in &self.facts {
            writeln!(text, "- {name}: {}", cell(value))?;
        }
        for part in &self.parts {
            writeln!(text, "\n## {}: {}\n", part.title, mark(part.passed))?;
            writeln!(text, "| | Step | Seen |\n|---|---|---|")?;
            for step in &part.steps {
                let (mark, seen) = (mark(step.passed), cell(&step.seen));
                writeln!(text, "| {mark} | {} | {seen} |", step.expected)?;
            }
            if !part.passed {
                writeln!(text, "\nThis part stopped at the last step above.")?;
            }
        }
        Ok(text)
    }
}

fn mark(passed: bool) -> &'static str {
    if passed { "PASSED" } else { "FAILED" }
}

/// Keeps text from a node inside one table cell.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_only_if_every_part_ran_to_its_end() {
        let mut report = Report::default();
        assert!(!report.passed());

        report.start_part("one");
        assert!(report.check("works", true, "yes").is_ok());
        assert!(!report.passed());
        report.finish_part();
        assert!(report.passed());

        report.start_part("two");
        assert!(report.need("asks", Err::<(), _>("a | b\nc")).is_err());
        report.finish_part();
        assert!(!report.passed());
        let text = report.to_markdown();
        assert!(text.contains("- result: **FAILED**"));
        assert!(text.contains("## one: PASSED"));
        assert!(text.contains("| FAILED | asks | error: a \\| b c |"));
    }

    #[test]
    fn part_without_steps_fails() {
        let mut report = Report::default();
        report.start_part("empty");
        report.finish_part();
        assert!(!report.passed());
    }
}
