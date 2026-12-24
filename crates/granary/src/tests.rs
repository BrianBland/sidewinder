use crate::class::{batch_of, bytes_of, class_of, need, piece_of, CLASSES, LARGEST, LARGEST_LOT, LOTS};

#[test]
fn a_class_holds_what_is_asked_of_it_and_wastes_at_most_a_fifth() {
    assert_eq!(class_of(LARGEST), CLASSES - 1);
    for size in 1..=LARGEST {
        let class = class_of(size);
        assert!(bytes_of(class) >= size);
        assert!(class == 0 || bytes_of(class - 1) < size);
        assert!(size < 64 || 5 * (bytes_of(class) - size) < bytes_of(class));
    }
    for class in 0..CLASSES {
        assert!(piece_of(class) % bytes_of(class) == 0 || !bytes_of(class).is_power_of_two());
        assert!(batch_of(class) >= 2);
        for shift in 0..13 {
            let need = need(bytes_of(class), 1 << shift);
            assert!(need > LARGEST || shift <= 4 || bytes_of(class_of(need)) % (1 << shift) == 0);
        }
    }
}

#[test]
fn a_lot_is_made_of_whole_pages_and_wastes_at_most_a_fifth() {
    assert_eq!(class_of(LARGEST + 1), CLASSES);
    assert_eq!(class_of(LARGEST_LOT), CLASSES + LOTS - 1);
    assert_eq!(bytes_of(CLASSES + LOTS - 1), LARGEST_LOT);
    for class in CLASSES..CLASSES + LOTS {
        let (below, bytes) = (bytes_of(class - 1), bytes_of(class));
        assert_eq!(bytes % 4096, 0);
        assert!(class_of(bytes) == class && class_of(below + 1) == class);
        assert!(5 * (bytes - below) <= bytes);
    }
}
