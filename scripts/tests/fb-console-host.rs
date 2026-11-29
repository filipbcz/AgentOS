// Host-compiled real GOP renderer; framebuffer memory is provided by unit tests.
#[path = "../../kernel/fb_console.rs"] mod fb_console;


use fb_console::{glyph, Geometry, PanicDisplay, PANIC_TEXT_BYTES};

const SENTINEL: u32 = 0x12345678;
const BLACK: u32 = 0;
const WHITE: u32 = 0xffffff;

// Independent expected pixel lookup in the owned host allocation. The
// production panic renderer must draw exactly the expected bitmap and
// must not write the row padding, surrounding rows, or canaries.
fn cell(pixels: &[u32], stride: usize, x: usize, y: usize, scale: usize, expected: u8) {
    let bits = glyph(expected);
    for dy in 0..9*scale {
        for dx in 0..6*scale {
            let row=dy/scale;
            let col=dx/scale;
            let color=if row<7 && col<5 && bits[row] & (16>>col)!=0 {WHITE} else {BLACK};
            assert_eq!(pixels[(y+dy)*stride+x+dx], color, "cell {expected:?} at {x},{y} pixel {dx},{dy}");
        }
    }
}

#[test]
fn panic_without_publication_does_not_touch_gop() {
    let mut pixels=[SENTINEL; 6*9];
    let display=PanicDisplay::new();
    let output=display.begin().unwrap();
    assert!(display.started());
    assert!(!output.paint(b"panic"));
    assert!(display.begin().is_none());
    let geometry=unsafe{Geometry::new(pixels.as_mut_ptr(),6,9,6,0)}.unwrap();
    assert!(!unsafe{display.publish(geometry)});
    assert_eq!(pixels,[SENTINEL; 6*9]);
}

#[test]
fn panic_publishes_once_and_normal_writer_stops_without_locking() {
    let mut pixels=[SENTINEL; 24*18];
    let display=PanicDisplay::new();
    let geometry=unsafe{Geometry::new(pixels.as_mut_ptr(),24,18,24,0)}.unwrap();
    assert!(unsafe{display.publish(geometry)});
    assert!(!unsafe{display.publish(geometry)});
    assert!(unsafe{display.normal_pixel(pixels.as_mut_ptr(),0xaaaaaa)});
    assert_eq!(pixels[0],0xaaaaaa);
    let output=display.begin().unwrap();
    assert!(display.begin().is_none());
    assert!(output.paint(b"A"));
    cell(&pixels,24,0,0,1,b'A');
    let before=pixels;
    assert!(!unsafe{display.normal_pixel(pixels.as_mut_ptr(),0xbbbbbb)});
    assert_eq!(pixels,before);
}

#[test]
fn panic_glyphs_wrap_and_controls_do_not_move_backwards_or_escape() {
    // Four columns, three rows; stride padding and non-cell remainder.
    for format in [0,1] {
        let (width,height,stride)=(25,28,29);
        let mut allocation=vec![SENTINEL;stride*height+8];
        let pixels=&mut allocation[4..4+stride*height];
        let geometry=unsafe{Geometry::new(pixels.as_mut_ptr(),width,height,stride,format)}.unwrap();
        assert_eq!(geometry.byte_range().len(),stride*height*4);
        let display=PanicDisplay::new();
        assert!(unsafe{display.publish(geometry)});
        assert!(display.begin().unwrap().paint(b"AB\r\nCDEF\x08\t\x1bZ"));
        for (i,&byte) in b"AB  CDEF? ?Z".iter().enumerate() {
            cell(pixels,stride,(i%4)*6,(i/4)*9,1,byte);
        }
        for y in 0..height {
            let start=if y<27 {24} else {0};
            assert!(pixels[y*stride+start..(y+1)*stride].iter().all(|&p|p==SENTINEL));
        }
        assert!(allocation[..4].iter().all(|&p|p==SENTINEL));
        assert!(allocation[4+stride*height..].iter().all(|&p|p==SENTINEL));
    }
}

#[test]
fn panic_tiny_geometry_truncates_without_writing_padding_or_canaries() {
    let mut pixels=[SENTINEL;8*10+2];
    let display=PanicDisplay::new();
    let geometry=unsafe{Geometry::new(pixels.as_mut_ptr(),6,9,8,1)}.unwrap();
    assert!(unsafe{display.publish(geometry)});
    assert!(display.begin().unwrap().paint(b"AGENTOS KERNEL PANIC: a long failure"));
    cell(&pixels,8,0,0,1,b'A');
    for y in 0..9 { assert_eq!(&pixels[y*8+6..y*8+8],&[SENTINEL;2]); }
    assert!(pixels[72..].iter().all(|&p|p==SENTINEL));
}

#[test]
fn panic_rejects_invalid_geometry_before_any_pixel_access() {
    let mut pixels=[SENTINEL; 80];
    let ptr=pixels.as_mut_ptr();
    for (base,w,h,s,format) in [
        (core::ptr::null_mut(),6,9,6,0),
        (ptr.cast::<u8>().wrapping_add(1).cast::<u32>(),6,9,6,0),
        (ptr,5,9,6,0), (ptr,6,8,6,0), (ptr,6,9,5,0),
        (ptr,6,9,6,2), (ptr,6,9,usize::MAX,0),
        ((usize::MAX-3) as *mut u32,6,9,6,0)
    ] {
        assert!(unsafe{Geometry::new(base,w,h,s,format)}.is_none());
    }
    let display=PanicDisplay::new();
    assert!(!display.begin().unwrap().paint(b"PANIC"));
    assert_eq!(pixels,[SENTINEL;80]);
}

#[test]
fn panic_large_geometry_uses_bounded_panel_and_does_not_consume_byte_257() {
    let (width,height,stride)=(1000,120,1003);
    let mut pixels=vec![SENTINEL;stride*height+8];
    let display=PanicDisplay::new();
    let geometry=unsafe{Geometry::new(pixels.as_mut_ptr(),width,height,stride,0)}.unwrap();
    assert!(unsafe{display.publish(geometry)});
    let mut message=vec![b'A';PANIC_TEXT_BYTES];
    message.push(b'Z');
    assert!(display.begin().unwrap().paint(&message));
    // 80 columns at scale 2, 4 rows: exactly 256 glyphs plus blank
    // cells, not a full-screen clear or a traversal of the extra byte.
    for i in 0..320 {
        cell(&pixels,stride,(i%80)*12,(i/80)*18,2,
            if i<PANIC_TEXT_BYTES {b'A'} else {b' '});
    }
    for y in 0..height {
        let start=if y<72 {960} else {0};
        assert!(pixels[y*stride+start..(y+1)*stride].iter().all(|&p|p==SENTINEL));
    }
    assert!(pixels[stride*height..].iter().all(|&p|p==SENTINEL));
}

#[test]
fn concurrent_panic_claims_allow_only_one_emergency_painter() {
    let mut pixels=[SENTINEL;24*18];
    let display=PanicDisplay::new();
    let geometry=unsafe{Geometry::new(pixels.as_mut_ptr(),24,18,24,0)}.unwrap();
    assert!(unsafe{display.publish(geometry)});
    let barrier=std::sync::Barrier::new(4);
    let winners=std::thread::scope(|scope| {
        let mut children=Vec::new();
        for _ in 0..4 {
            children.push(scope.spawn(|| {
                barrier.wait();
                display.begin().map_or(false, |output| output.paint(b"A"))
            }));
        }
        children.into_iter().map(|child| usize::from(child.join().unwrap())).sum::<usize>()
    });
    assert_eq!(winners,1);
    cell(&pixels,24,0,0,1,b'A');
    assert!(display.begin().is_none());
}
