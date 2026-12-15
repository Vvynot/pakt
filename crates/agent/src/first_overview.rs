//! A session-wide chart must not force a cold search into full SQL indexing.
//! Reuse the indexer's protocol classifier; never infer a label from a port.
//! A page costs one tag for uniform traffic, or one byte per record when mixed.
//! Time, captured bytes and wire bytes always come from the committed index.
use super::*;
use protocol_analyzer_paged_history::{extract::extract_for_index, workbench::ProtocolBin};
use protocol_analyzer_paged_history::{
    history::PAGE_ROWS,
    workbench::{AdjacentPage, ListRow, PacketEdge, PacketPage},
};
use std::collections::BTreeMap;

enum Tags {
    Single(u8),
    Mixed(Box<[u8]>),
}
impl Tags {
    fn at(&self, index: usize) -> usize {
        match self {
            Self::Single(label) => *label as usize,
            Self::Mixed(labels) => labels[index] as usize,
        }
    }
}

#[derive(Default)]
pub(super) struct Overview {
    dictionary: Vec<String>,
    tags: Vec<Tags>,
    disabled: bool,
}

impl Overview {
    fn label_page(
        &mut self,
        reader: &mut Reader,
        page: &IndexPage,
        linktype: u32,
        buffer: &mut Vec<u8>,
    ) -> Result<(), RpcError> {
        let mut labels = [0_u8; PAGE as usize];
        let mut index = 0;
        reader.visit_bodies(page, buffer, |body| {
            let label = extract_for_index(linktype, body).protocol;
            let tag = self
                .dictionary
                .iter()
                .position(|name| name == &label)
                .unwrap_or_else(|| {
                    let next = self.dictionary.len();
                    if next < 64 {
                        self.dictionary.push(label.into_owned());
                    } else {
                        self.disabled = true;
                    }
                    next
                });
            labels[index] = tag as u8;
            index += 1;
        })?;
        let tags = if labels[..index].iter().all(|&label| label == labels[0]) {
            Tags::Single(labels[0])
        } else {
            Tags::Mixed(labels[..index].into())
        };
        self.tags.push(tags);
        Ok(())
    }

    /// Resolve the page from tag and time indexes. Only bodies shown in the
    /// table are decoded again. The look-ahead row controls pagination even
    /// when matches are millions of arrival IDs apart.
    fn packet_page(
        &self,
        reader: &mut Reader,
        request: &Request,
        directory: &[Envelope],
        matches: &[bool],
        linktype: u32,
    ) -> Result<Response, RpcError> {
        let through = request.through_id;
        let (lo, hi, forward) = match request.operation {
            Operation::Rows { before } => (0, before.map_or(through, |id| id - 1), false),
            Operation::Adjacent {
                edge: PacketEdge::Older(id),
            } => (0, id - 1, false),
            Operation::Adjacent {
                edge: PacketEdge::Newer(id),
            } => (id, through, true),
            _ => unreachable!(),
        };
        let mut page = IndexPage::new();
        let mut rows = Vec::with_capacity(PAGE_ROWS);
        let mut more = false;
        let pages = lo / PAGE..hi.div_ceil(PAGE);
        let from = request.window.from;
        let to = request.window.to;
        'scan: for offset in 0..pages.end.saturating_sub(pages.start) {
            let index = if forward {
                pages.start + offset
            } else {
                pages.end - 1 - offset
            };
            let first = index * PAGE;
            let envelope = &directory[index as usize];
            if i128::from(envelope.min) >= to || i128::from(envelope.max) < from {
                continue;
            }
            let tags = &self.tags[index as usize];
            if matches!(tags,Tags::Single(code) if !matches[*code as usize]) {
                continue;
            }
            reader.index_page(first, (hi - first).min(PAGE) as usize, &mut page)?;
            let mut records = page.iter();
            while let Some(record) = if forward {
                records.next()
            } else {
                records.next_back()
            } {
                if record.id < lo
                    || !(from..to).contains(&i128::from(record.timestamp_ns))
                    || !matches[tags.at((record.id - first) as usize)]
                {
                    continue;
                }
                if rows.len() == PAGE_ROWS {
                    more = true;
                    break 'scan;
                }
                let obs = observed(reader.packet_from_index(record)?, linktype);
                rows.push(
                    ListRow::from_observation(record.id as i64, &obs.observation)
                        .map_err(query_error)?,
                );
            }
        }
        if forward {
            rows.reverse();
        }
        Ok(if matches!(request.operation, Operation::Rows { .. }) {
            let next_before = more.then(|| rows.last().unwrap().id as u64 + 1);
            Response::Rows(PacketPage { rows, next_before })
        } else {
            Response::Adjacent(AdjacentPage { rows, more })
        })
    }

    /// Whole pages only. A query may pin an earlier prefix, so the last page
    /// of the prefix is decoded once and clipped again when counting.
    pub(super) fn answer(
        &mut self,
        reader: &mut Reader,
        request: &Request,
        session: &Session,
        directory: &[Envelope],
    ) -> Result<Option<Value>, RpcError> {
        if self.disabled {
            return Ok(None);
        }
        let width = match request.operation {
            Operation::Facets
            | Operation::Count { through: None }
            | Operation::Rows { .. }
            | Operation::Adjacent { .. } => None,
            Operation::Buckets { width_ns } => Some(width_ns),
            _ => return Ok(None),
        };
        let expression = request.window.expression.as_ref();
        if let Some(expr) = expression {
            if expr.protocol_catalog(&[]).map_err(query_error)?.is_none() {
                return Ok(None);
            }
        }
        let start = Instant::now();
        let through = request.through_id;
        let n = through.div_ceil(PAGE) as usize;
        let mut page = IndexPage::new();
        let mut data = Vec::new();
        while self.tags.len() < n {
            reader.index_page(self.tags.len() as u64 * PAGE, PAGE as usize, &mut page)?;
            self.label_page(reader, &page, session.linktype, &mut data)?;
            if self.disabled {
                return Ok(None);
            }
            if self.tags.len() < n && start.elapsed() >= Duration::from_millis(65) {
                return Ok(Some(json!({"phase":"indexing","through_id":through,
                    "indexed":self.tags.len() as u64 * PAGE,"stage":"protocols"})));
            }
        }
        let matches = match expression {
            Some(expr) => expr
                .protocol_catalog(&self.dictionary)
                .map_err(query_error)?
                .ok_or_else(|| query_error("unsupported protocol catalog"))?,
            None => vec![true; self.dictionary.len()],
        };
        let ready = |result: Response| {
            Ok(Some(
                json!({"phase":"ready","through_id":through,"indexed":through,
            "stage":"protocols","result":result}),
            ))
        };
        if matches!(
            request.operation,
            Operation::Rows { .. } | Operation::Adjacent { .. }
        ) {
            return ready(self.packet_page(
                reader,
                request,
                directory,
                &matches,
                session.linktype,
            )?);
        }
        let (from, to) = (request.window.from, request.window.to);
        let bin_count = width.map_or(1, |w| ((to - from - 1) / w + 1) as usize);
        let mut counts = vec![vec![(0u64, 0u64); self.dictionary.len()]; bin_count];
        for (index, envelope) in directory.iter().take(n).enumerate() {
            if i128::from(envelope.min) >= to || i128::from(envelope.max) < from {
                continue;
            }
            let first = index as u64 * PAGE;
            reader.index_page(first, (through - first).min(PAGE) as usize, &mut page)?;
            let tags = &self.tags[index];
            for (position, record) in page.iter().enumerate() {
                let time = i128::from(record.timestamp_ns);
                if !(from..to).contains(&time) {
                    continue;
                }
                let bucket = width.map_or(0, |w| ((time - from) / w) as usize);
                let tag = tags.at(position);
                if !matches[tag] {
                    continue;
                }
                let stat = &mut counts[bucket][tag];
                stat.0 += 1;
                // Report what went on the wire for the plot and what was
                // retained for the filter facets, matching the history reader.
                stat.1 += u64::from(if width.is_some() {
                    record.original_len()
                } else {
                    record.captured_len
                });
            }
        }
        if matches!(request.operation, Operation::Count { .. }) {
            return ready(Response::Count(counts[0].iter().map(|pair| pair.0).sum()));
        }
        let result = match width {
            Some(w) => {
                let mut bins = Vec::new();
                for (i, row) in counts.into_iter().enumerate() {
                    let mut bin = ProtocolBin {
                        start_ns: from + i as i128 * w,
                        counts: BTreeMap::new(),
                        wire_bytes: BTreeMap::new(),
                    };
                    for (label, (count, bytes)) in self.dictionary.iter().zip(row) {
                        if count != 0 {
                            bin.counts.insert(label.clone(), count);
                            bin.wire_bytes.insert(label.clone(), bytes);
                        }
                    }
                    if !bin.counts.is_empty() {
                        bins.push(bin)
                    }
                }
                Response::Buckets(bins)
            }
            None => {
                let mut facets = self
                    .dictionary
                    .iter()
                    .zip(counts.pop().unwrap())
                    .filter(|(_, (count, _))| *count > 0)
                    .map(|(name, (count, bytes))| (name.clone(), count, bytes))
                    .collect::<Vec<_>>();
                facets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                Response::Facets(facets)
            }
        };
        ready(result)
    }
}
