//! Immutable independently keyed AVL nodes. Deleting a path retires every preceding ancestor key.
use super::*;
const NODE_BYTES: usize = 64 * 1024;
const MAX_HEIGHT: u32 = 32;
#[derive(Clone)]
pub(super) struct Link {
    pub id: Id,
    key: Secret,
    count: u64,
    height: u32,
}
wire_struct!(Link {
    id,
    key,
    count,
    height
});
#[derive(Clone)]
struct Node {
    key: Vec<u8>,
    value: Secret,
    left: Option<Link>,
    right: Option<Link>,
}
wire_struct!(Node {
    key,
    value,
    left,
    right
});
fn height(r: &Option<Link>) -> u32 {
    r.as_ref().map_or(0, |r| r.height)
}
fn count(r: &Option<Link>) -> u64 {
    r.as_ref().map_or(0, |r| r.count)
}
pub(super) fn size(r: &Option<Link>) -> u64 {
    count(r)
}
pub(super) struct Tree<'a, O: ArchiveObjects> {
    pub objects: &'a mut O,
    pub vault: Id,
}
impl<O: ArchiveObjects> Tree<'_, O> {
    fn read(&mut self, r: &Link) -> Result<Node> {
        if r.height == 0
            || r.height > MAX_HEIGHT
            || r.count == 0
            || r.count > MAX_ROWS
            || r.key.0.len() != 32
        {
            return Err(Error::Crypto);
        }
        let bytes = self.objects.get(r.id)?.ok_or(Error::Missing(r.id))?;
        bytes.validate()?;
        if bytes.id != r.id {
            return Err(Error::Crypto);
        }
        if bytes.bytes.len() > NODE_BYTES {
            return Err(Error::Limit);
        }
        let plain = crypto::open_derived(&r.key, b"archive AVL node/1", &self.vault, &bytes.bytes)?;
        let n = Node::decode(&plain.0)?;
        if [&n.left, &n.right].iter().any(|c| {
            c.as_ref()
                .is_some_and(|r| r.height > MAX_HEIGHT || r.count > MAX_ROWS)
        }) {
            return Err(Error::Crypto);
        }
        if n.key.len() > 128
            || n.value.0.len() > NODE_BYTES / 2
            || height(&n.left).abs_diff(height(&n.right)) > 1
            || r.height != 1 + height(&n.left).max(height(&n.right))
            || r.count != 1 + count(&n.left) + count(&n.right)
        {
            return Err(Error::Crypto);
        }
        Ok(n)
    }
    pub(super) fn children(&mut self, link: &Link) -> Result<Vec<Link>> {
        let n = self.read(link)?;
        Ok(n.left.into_iter().chain(n.right).collect())
    }
    fn node(
        &mut self,
        key: Vec<u8>,
        value: Secret,
        left: Option<Link>,
        right: Option<Link>,
    ) -> Result<Link> {
        let height = 1 + height(&left).max(height(&right));
        let count = 1 + count(&left) + count(&right);
        if height > MAX_HEIGHT
            || count > MAX_ROWS
            || key.len() > 128
            || value.0.len() > NODE_BYTES / 2
        {
            return Err(Error::Limit);
        }
        let n = Node {
            key,
            value,
            left,
            right,
        };
        let key = Secret::random();
        let bytes = crypto::seal_derived(
            &key,
            b"archive AVL node/1",
            &self.vault,
            &Zeroizing::new(n.encode()),
        )?;
        if bytes.len() > NODE_BYTES {
            return Err(Error::Limit);
        }
        let object = ArchiveObject::new(bytes)?;
        let id = object.id;
        self.objects.put(&object)?;
        Ok(Link {
            id,
            key,
            count,
            height,
        })
    }
    fn balance(
        &mut self,
        key: Vec<u8>,
        value: Secret,
        left: Option<Link>,
        right: Option<Link>,
    ) -> Result<Link> {
        if height(&left) > height(&right) + 1 {
            let l = self.read(left.as_ref().ok_or(Error::State)?)?;
            if height(&l.left) >= height(&l.right) {
                let r = self.node(key, value, l.right, right)?;
                return self.node(l.key, l.value, l.left, Some(r));
            }
            let pivot = self.read(l.right.as_ref().ok_or(Error::State)?)?;
            let l = self.node(l.key, l.value, l.left, pivot.left)?;
            let r = self.node(key, value, pivot.right, right)?;
            return self.node(pivot.key, pivot.value, Some(l), Some(r));
        }
        if height(&right) > height(&left) + 1 {
            let r = self.read(right.as_ref().ok_or(Error::State)?)?;
            if height(&r.right) >= height(&r.left) {
                let l = self.node(key, value, left, r.left)?;
                return self.node(r.key, r.value, Some(l), r.right);
            }
            let pivot = self.read(r.left.as_ref().ok_or(Error::State)?)?;
            let l = self.node(key, value, left, pivot.left)?;
            let r = self.node(r.key, r.value, pivot.right, r.right)?;
            return self.node(pivot.key, pivot.value, Some(l), Some(r));
        }
        self.node(key, value, left, right)
    }
    pub fn get(&mut self, root: &Option<Link>, key: &[u8]) -> Result<Option<Secret>> {
        let mut r = root.clone();
        for _ in 0..MAX_HEIGHT {
            let Some(link) = r else {
                return Ok(None);
            };
            let n = self.read(&link)?;
            match key.cmp(&n.key) {
                std::cmp::Ordering::Less => r = n.left,
                std::cmp::Ordering::Greater => r = n.right,
                std::cmp::Ordering::Equal => return Ok(Some(n.value)),
            }
        }
        Err(Error::Limit)
    }
    pub fn insert(
        &mut self,
        root: Option<Link>,
        key: Vec<u8>,
        value: Secret,
    ) -> Result<Option<Link>> {
        match root {
            None => Ok(Some(self.node(key, value, None, None)?)),
            Some(r) => {
                let n = self.read(&r)?;
                match key.cmp(&n.key) {
                    std::cmp::Ordering::Equal => {
                        if n.value.0 != value.0 {
                            return Err(Error::Conflict);
                        }
                        Ok(Some(r))
                    }
                    std::cmp::Ordering::Less => {
                        let l = self.insert(n.left, key, value)?;
                        Ok(Some(self.balance(n.key, n.value, l, n.right)?))
                    }
                    std::cmp::Ordering::Greater => {
                        let right = self.insert(n.right, key, value)?;
                        Ok(Some(self.balance(n.key, n.value, n.left, right)?))
                    }
                }
            }
        }
    }
    fn minimum(&mut self, r: &Link) -> Result<(Vec<u8>, Secret)> {
        let mut n = self.read(r)?;
        for _ in 0..MAX_HEIGHT {
            match n.left {
                None => return Ok((n.key, n.value)),
                Some(r) => n = self.read(&r)?,
            }
        }
        Err(Error::Limit)
    }
    pub fn remove(&mut self, root: Option<Link>, key: &[u8]) -> Result<Option<Link>> {
        let Some(r) = root else {
            return Ok(None);
        };
        let n = self.read(&r)?;
        match key.cmp(&n.key) {
            std::cmp::Ordering::Less => {
                let l = self.remove(n.left, key)?;
                Ok(Some(self.balance(n.key, n.value, l, n.right)?))
            }
            std::cmp::Ordering::Greater => {
                let right = self.remove(n.right, key)?;
                Ok(Some(self.balance(n.key, n.value, n.left, right)?))
            }
            std::cmp::Ordering::Equal => match (n.left, n.right) {
                (None, r) | (r, None) => Ok(r),
                (l, Some(r)) => {
                    let (k, v) = self.minimum(&r)?;
                    let right = self.remove(Some(r), &k)?;
                    Ok(Some(self.balance(k, v, l, right)?))
                }
            },
        }
    }
    pub fn scan(
        &mut self,
        root: &Option<Link>,
        lower: &[u8],
        upper: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Secret>> {
        let mut result = Vec::new();
        self.walk(root, lower, upper, after, limit, &mut result)?;
        Ok(result)
    }
    fn walk(
        &mut self,
        root: &Option<Link>,
        lower: &[u8],
        upper: &[u8],
        after: Option<&[u8]>,
        limit: usize,
        out: &mut Vec<Secret>,
    ) -> Result<()> {
        if out.len() >= limit {
            return Ok(());
        }
        let Some(r) = root else {
            return Ok(());
        };
        let n = self.read(r)?;
        if n.key.as_slice() < lower || after.is_some_and(|a| n.key.as_slice() <= a) {
            return self.walk(&n.right, lower, upper, after, limit, out);
        }
        if n.key.as_slice() > upper {
            return self.walk(&n.left, lower, upper, after, limit, out);
        }
        self.walk(&n.left, lower, upper, after, limit, out)?;
        if out.len() < limit {
            out.push(n.value);
        }
        self.walk(&n.right, lower, upper, after, limit, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn immutable_avl_handles_adversarial_insert_delete_order_and_frozen_roots() {
        let mut objects = MemoryArchiveObjects::default();
        let mut tree = Tree {
            objects: &mut objects,
            vault: [1; 32],
        };
        let mut root = None;
        let mut frozen = None;
        for i in 0..513u32 {
            root = tree
                .insert(
                    root,
                    i.to_be_bytes().to_vec(),
                    Secret(i.to_be_bytes().to_vec()),
                )
                .unwrap();
            if i == 127 {
                frozen = root.clone();
            }
        }
        assert!(root.as_ref().unwrap().height < 16);
        assert_eq!(size(&root), 513);
        assert_eq!(
            tree.scan(&frozen, &[0; 4], &[255; 4], None, 1024)
                .unwrap()
                .len(),
            128
        );
        for i in (0..513u32).step_by(3) {
            root = tree.remove(root, &i.to_be_bytes()).unwrap();
        }
        for i in 0..513u32 {
            assert_eq!(
                tree.get(&root, &i.to_be_bytes()).unwrap().is_some(),
                i % 3 != 0
            );
        }
        let scan = tree
            .scan(
                &root,
                &200u32.to_be_bytes(),
                &300u32.to_be_bytes(),
                Some(&210u32.to_be_bytes()),
                64,
            )
            .unwrap();
        let expected: Vec<_> = (211..=300u32).filter(|i| i % 3 != 0).take(64).collect();
        assert_eq!(
            scan.into_iter()
                .map(|v| u32::from_be_bytes(v.0.as_slice().try_into().unwrap()))
                .collect::<Vec<_>>(),
            expected
        );
        for i in (0..513u32).rev() {
            root = tree.remove(root, &i.to_be_bytes()).unwrap();
        }
        assert!(root.is_none());
        assert_eq!(size(&frozen), 128);
    }
}
