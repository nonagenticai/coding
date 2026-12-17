/// A well-formed item model.
pub struct Item {
    pub id: i64,
}

/// Build an item from an id.
pub fn make_item(id: i64) -> Item {
    Item { id }
}
