use crate::class::{batch_of, bytes_of, class_of, need, piece_of, CLASSES, LARGEST};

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
