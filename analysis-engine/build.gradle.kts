import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Label
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes

buildscript {
    repositories { mavenCentral() }
    dependencies { classpath("org.ow2.asm:asm:9.11.1") }
}

plugins {
    java
    application
}

group = "dev.unrat"
version = "0.2.0"

repositories {
    mavenCentral()
}

// Only used by the opt-in `realJars` task, which copies published open-source mods
// into build/real-jars so the engine can be exercised against genuine archives.
val realJars: Configuration = configurations.create("realJars") { isTransitive = false }

repositories {
    maven("https://maven.fabricmc.net/") { content { includeGroupByRegex("net\\.fabricmc.*") } }
}

val vineflower: Configuration = configurations.create("vineflower") { isTransitive = false }

/**
 * Vineflower with a check in every loop, so that a method that takes too long or too much memory can be
 * stopped. It relies on Thread.stop for that, which Java no longer supports.
 */
val stoppableVineflower = tasks.register("stoppableVineflower") {
    val source = files(vineflower)
    val target = layout.buildDirectory.file("vineflower/vineflower-1.12.0-stoppable.jar")
    inputs.files(source)
    outputs.file(target)
    doLast {
        val halt = "dev/unrat/engine/decompiler/Halt"
        var loops = 0
        var stops = 0
        ZipOutputStream(target.get().asFile.outputStream()).use { out ->
            ZipFile(source.singleFile).use { jar ->
                for (entry in jar.entries().asSequence().filter { !it.isDirectory }.sortedBy { it.name }) {
                    var bytes = jar.getInputStream(entry).use { it.readBytes() }
                    if (entry.name.startsWith("org/jetbrains/java/decompiler/") && entry.name.endsWith(".class")) {
                        val reader = ClassReader(bytes)
                        val writer = ClassWriter(reader, 0)
                        reader.accept(object : ClassVisitor(Opcodes.ASM9, writer) {
                            override fun visitMethod(access: Int, name: String, desc: String, signature: String?, exceptions: Array<String>?): MethodVisitor =
                                object : MethodVisitor(Opcodes.ASM9, super.visitMethod(access, name, desc, signature, exceptions)) {
                                    val seen = HashSet<Label>()

                                    override fun visitLabel(label: Label) {
                                        seen.add(label)
                                        super.visitLabel(label)
                                    }

                                    override fun visitJumpInsn(opcode: Int, label: Label) {
                                        if (label in seen) {
                                            super.visitMethodInsn(Opcodes.INVOKESTATIC, halt, "check", "()V", false)
                                            loops++
                                        }
                                        super.visitJumpInsn(opcode, label)
                                    }

                                    override fun visitMethodInsn(opcode: Int, owner: String, method: String, d: String, itf: Boolean) {
                                        if (owner == "java/lang/Thread" && method == "stop") {
                                            super.visitMethodInsn(Opcodes.INVOKESTATIC, halt, "kill", "(Ljava/lang/Thread;)V", false)
                                            stops++
                                        } else {
                                            super.visitMethodInsn(opcode, owner, method, d, itf)
                                        }
                                    }
                                }
                        }, 0)
                        bytes = writer.toByteArray()
                    }
                    out.putNextEntry(ZipEntry(entry.name).apply { time = 315619200000L })
                    out.write(bytes)
                    out.closeEntry()
                }
            }
        }
        check(loops > 1000 && stops == 1) { "Vineflower changed: $loops loops, $stops stops" }
    }
}

dependencies {
    vineflower("org.vineflower:vineflower:1.12.0")
    implementation(files(stoppableVineflower))
    implementation("org.ow2.asm:asm:9.11.1")
    implementation("org.ow2.asm:asm-tree:9.11.1")
    implementation("org.ow2.asm:asm-analysis:9.11.1")
    implementation("org.ow2.asm:asm-commons:9.11.1")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.23.1")
    implementation("com.fasterxml.jackson.dataformat:jackson-dataformat-toml:2.23.1")

    // Turns Android bytecode into Java bytecode, so that every other part of the engine can read it.
    implementation("de.femtopedia.dex2jar:dex-translator:2.4.39") { isTransitive = false }
    implementation("de.femtopedia.dex2jar:dex-reader:2.4.39") { isTransitive = false }
    implementation("de.femtopedia.dex2jar:dex-reader-api:2.4.39") { isTransitive = false }
    implementation("de.femtopedia.dex2jar:dex-ir:2.4.39") { isTransitive = false }
    // Disassembles x86 code of Windows programs.
    implementation("io.github.icedland.iced:iced-x86:1.21.0")

    testImplementation(platform("org.junit:junit-bom:6.1.0"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")

    realJars("net.fabricmc.fabric-api:fabric-api:0.119.2+1.21.4")
    realJars("com.google.guava:guava:33.4.0-jre")
}


tasks.withType<JavaCompile>().configureEach {
    options.release = 21
    options.encoding = "UTF-8"
    options.compilerArgs.add("-Xlint:all,-serial,-processing")
}

application { mainClass = "dev.unrat.engine.Main" }

tasks.test {
    useJUnitPlatform()
    maxHeapSize = "1g"
    maxParallelForks = 4
    testLogging { events("failed", "skipped"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}

tasks.jar {
    manifest { attributes("Main-Class" to "dev.unrat.engine.Main", "Implementation-Version" to project.version) }
}

/** Flat directory of engine.jar plus its libraries, consumed by the desktop package. */
tasks.register<Sync>("engineDist") {
    from(tasks.jar) { rename { "unrat-engine.jar" } }
    from(configurations.runtimeClasspath)
    into(layout.buildDirectory.dir("engine"))
}

tasks.register<Sync>("realJars") {
    from(realJars)
    into(layout.buildDirectory.dir("real-jars"))
}

tasks.register<JavaExec>("fixtures") {
    description = "Writes the inert sample archives to ../fixtures"
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass = "dev.unrat.engine.Fixtures"
    args("../fixtures")
}
