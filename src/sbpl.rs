use std::str::FromStr;

pub(crate) enum Expr {
    Atom(Atom),
    List(Vec<Expr>),
}

impl std::fmt::Display for Expr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Expr::Atom(atom) => write!(f, "{atom}"),
            Expr::List(sexps) => {
                write!(f, "(")?;
                for (i, sexp) in sexps.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{sexp}")?;
                }
                write!(f, ")")?;
                Ok(())
            }
        }
    }
}

impl<T, U> From<(T, U)> for Expr
where
    T: Into<Expr>,
    U: Into<Expr>,
{
    fn from(val: (T, U)) -> Self {
        Expr::List(vec![val.0.into(), val.1.into()])
    }
}

impl<T1, T2, T3> From<(T1, T2, T3)> for Expr
where
    T1: Into<Expr>,
    T2: Into<Expr>,
    T3: Into<Expr>,
{
    fn from(val: (T1, T2, T3)) -> Self {
        Expr::List(vec![val.0.into(), val.1.into(), val.2.into()])
    }
}

pub(crate) enum Atom {
    Lit(String),
    String(String),
    Regex(String),
}

impl Atom {
    pub(crate) fn str(p: impl std::fmt::Display) -> Self {
        Atom::String(p.to_string())
    }
}

impl From<Atom> for Expr {
    fn from(val: Atom) -> Self {
        Expr::Atom(val)
    }
}

impl std::fmt::Display for Atom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Atom::Lit(lit) => write!(f, "{lit}"),
            Atom::String(str) => write!(f, r#""{str}""#),
            Atom::Regex(str) => write!(f, r#"#"{str}""#),
        }
    }
}

impl From<String> for Expr {
    fn from(val: String) -> Self {
        Expr::Atom(Atom::String(val))
    }
}

impl From<&'static str> for Expr {
    fn from(val: &'static str) -> Self {
        Expr::Atom(Atom::Lit(val.to_string()))
    }
}

#[derive(Clone, Debug)]
pub(crate) enum FileFilter {
    Literal(String),
    Subpath(String),
    Regex(String),
}

impl From<FileFilter> for Expr {
    fn from(val: FileFilter) -> Self {
        match val {
            FileFilter::Literal(path) => ("literal", path).into(),
            FileFilter::Subpath(path) => ("subpath", path).into(),
            FileFilter::Regex(path) => ("regex", Atom::Regex(path)).into(),
        }
    }
}

impl FromStr for FileFilter {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let filter = match s.split_once(':') {
            Some(("literal", path)) => Self::Literal(path.to_string()),
            Some(("subpath", path)) => Self::Subpath(path.to_string()),
            Some(("regex", path)) => Self::Regex(path.to_string()),
            Some((label, _)) => anyhow::bail!("unrecognized label: '{label}'"),
            None => Self::Literal(s.to_string()),
        };
        Ok(filter)
    }
}

#[derive(Clone, Debug)]
pub(crate) enum MachFilter {
    GlobalName(String),
    LocalName(String),
    GlobalNameRegex(String),
    LocalNameRegex(String),
}

impl From<MachFilter> for Expr {
    fn from(val: MachFilter) -> Self {
        match val {
            MachFilter::GlobalName(name) => ("global-name", name).into(),
            MachFilter::LocalName(name) => ("local-name", name).into(),
            MachFilter::GlobalNameRegex(name) => ("global-name-regex", Atom::Regex(name)).into(),
            MachFilter::LocalNameRegex(name) => ("local-name-regex", Atom::Regex(name)).into(),
        }
    }
}

impl FromStr for MachFilter {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let filter = match s.split_once(':') {
            Some(("global", name)) => Self::GlobalName(name.to_string()),
            Some(("global-regex", name)) => Self::GlobalNameRegex(name.to_string()),
            Some(("local", name)) => Self::LocalName(name.to_string()),
            Some(("local-regex", name)) => Self::LocalNameRegex(name.to_string()),
            Some((label, _)) => anyhow::bail!("unrecognized label: '{label}'"),
            None => Self::GlobalName(s.to_string()),
        };
        Ok(filter)
    }
}

#[derive(Clone, Debug)]
pub(crate) enum SysctlFilter {
    Name(String),
    NameRegex(String),
}

impl From<SysctlFilter> for Expr {
    fn from(val: SysctlFilter) -> Self {
        match val {
            SysctlFilter::Name(name) => ("sysctl-name", name).into(),
            SysctlFilter::NameRegex(name) => ("sysctl-name-regex", Atom::Regex(name)).into(),
        }
    }
}

impl FromStr for SysctlFilter {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let filter = match s.split_once(':') {
            Some(("name", name)) => Self::Name(name.to_string()),
            Some(("regex", name)) => Self::NameRegex(name.to_string()),
            Some((label, _)) => anyhow::bail!("unrecognized label: '{label}'"),
            None => Self::Name(s.to_string()),
        };
        Ok(filter)
    }
}

macro_rules! expr {
    ($($item:expr),* $(,)*) => {
        {
            let exprs: Vec<crate::sbpl::Expr> = vec![$(
                $item.into(),
            )*];
            crate::sbpl::Expr::List(exprs)
        }
    };
}
pub(crate) use expr;

macro_rules! expr_append {
    ($head:expr, $iter:expr $(,)*) => {{
        let mut xs = match $head {
            x @ crate::sbpl::Expr::Atom(_) => vec![x],
            crate::sbpl::Expr::List(xs) => xs,
        };
        xs.extend($iter.into_iter().map(Into::into));
        crate::sbpl::Expr::List(xs)
    }};
}
pub(crate) use expr_append;

macro_rules! expr_regex {
    ($re:expr) => {
        crate::sbpl::Expr::List(vec![
            "regex".into(),
            sbpl::Atom::Regex($re.to_string()).into(),
        ])
    };
}
pub(crate) use expr_regex;
