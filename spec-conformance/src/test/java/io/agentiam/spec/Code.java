package io.agentiam.spec;

import io.agentiam.tla.TlaAction;
import io.agentiam.tla.TlaConstant;
import io.agentiam.tla.TlaInvariant;
import io.agentiam.tla.TlaVariable;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import net.bytebuddy.jar.asm.AnnotationVisitor;
import net.bytebuddy.jar.asm.ClassReader;
import net.bytebuddy.jar.asm.ClassVisitor;
import net.bytebuddy.jar.asm.FieldVisitor;
import net.bytebuddy.jar.asm.MethodVisitor;
import net.bytebuddy.jar.asm.Opcodes;
import net.bytebuddy.jar.asm.RecordComponentVisitor;
import net.bytebuddy.jar.asm.Type;

/**
 * 앱의 클래스 파일에 붙은 {@code @Tla*}. 이름마다 붙은 곳을 모은다.
 *
 * @param notTests {@code @TlaInvariant}가 붙었지만 JUnit이 실행하지 않는 메서드
 */
record Code(Map<String, Set<String>> actions, Map<String, Set<String>> rules, Map<String, Set<String>> variables,
        Map<String, Set<String>> constants, Set<String> notTests) {

    private static final Set<String> TESTS = Set.of("Lorg/junit/jupiter/api/Test;",
            "Lorg/junit/jupiter/api/RepeatedTest;", "Lorg/junit/jupiter/params/ParameterizedTest;");
    private static final String DISABLED = "Lorg/junit/jupiter/api/Disabled;";

    static Code read() {
        var code = new Code(new TreeMap<>(), new TreeMap<>(), new TreeMap<>(), new TreeMap<>(), new TreeSet<>());
        for (var directory : System.getProperty("spec.classDirs").split(File.pathSeparator)) {
            for (var file : classes(Path.of(directory))) {
                code.scan(file);
            }
        }
        return code;
    }

    private void scan(Path file) {
        try (var in = Files.newInputStream(file)) {
            new ClassReader(in).accept(new Classes(), ClassReader.SKIP_CODE | ClassReader.SKIP_FRAMES);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static List<Path> classes(Path directory) {
        if (!Files.isDirectory(directory)) {
            throw new IllegalStateException("컴파일된 클래스가 없다: " + directory);
        }
        try (var files = Files.walk(directory)) {
            return files.filter(file -> file.toString().endsWith(".class")).sorted().toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private Map<String, Set<String>> namesOf(String annotation) {
        for (var each : Map.of(TlaAction.class, actions, TlaInvariant.class, rules, TlaVariable.class, variables,
                TlaConstant.class, constants).entrySet()) {
            if (Type.getDescriptor(each.getKey()).equals(annotation)) {
                return each.getValue();
            }
        }
        return null;
    }

    private AnnotationVisitor collect(String annotation, String place) {
        var names = namesOf(annotation);
        return names == null ? null : new AnnotationVisitor(Opcodes.ASM9) {

            @Override
            public void visit(String name, Object value) {
                names.computeIfAbsent((String) value, ignored -> new TreeSet<>()).add(place);
            }

            @Override
            public AnnotationVisitor visitArray(String name) {
                return this;
            }
        };
    }

    private final class Classes extends ClassVisitor {

        private String type;

        private Classes() {
            super(Opcodes.ASM9);
        }

        @Override
        public void visit(int version, int access, String name, String signature, String parent, String[] interfaces) {
            type = name.substring(name.lastIndexOf('/') + 1).replace('$', '.');
        }

        @Override
        public AnnotationVisitor visitAnnotation(String annotation, boolean visible) {
            return collect(annotation, type);
        }

        @Override
        public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
            return new FieldVisitor(Opcodes.ASM9) {

                @Override
                public AnnotationVisitor visitAnnotation(String annotation, boolean visible) {
                    return collect(annotation, type + "." + name);
                }
            };
        }

        /** record의 필드와 생성자에도 같은 애노테이션이 복사된다. 필드 쪽에서만 센다. */
        @Override
        public RecordComponentVisitor visitRecordComponent(String name, String descriptor, String signature) {
            return null;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] thrown) {
            var place = type + (name.equals("<init>") ? "" : "." + name);
            var annotations = new HashSet<String>();
            return new MethodVisitor(Opcodes.ASM9) {

                @Override
                public AnnotationVisitor visitAnnotation(String annotation, boolean visible) {
                    annotations.add(annotation);
                    return collect(annotation, place);
                }

                @Override
                public AnnotationVisitor visitParameterAnnotation(int parameter, String annotation, boolean visible) {
                    return name.equals("<init>") ? null : collect(annotation, place);
                }

                @Override
                public void visitEnd() {
                    if (annotations.contains(Type.getDescriptor(TlaInvariant.class))
                            && (annotations.contains(DISABLED) || annotations.stream().noneMatch(TESTS::contains))) {
                        notTests.add(place);
                    }
                }
            };
        }
    }

    /** 명세에 없는 이름과 붙은 곳. */
    static List<String> unknown(Map<String, Set<String>> used, Set<String> known) {
        var unknown = new ArrayList<String>();
        used.forEach((name, places) -> {
            if (!known.contains(name)) {
                unknown.add(name + " ← " + places);
            }
        });
        return unknown;
    }
}
