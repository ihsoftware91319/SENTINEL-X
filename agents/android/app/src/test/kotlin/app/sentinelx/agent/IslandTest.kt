package app.sentinelx.agent

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class IslandTest {
    @Test
    fun everyPictureIsThere() {
        val there = File("src/main/assets/island").list().orEmpty().toSet()
        val wanted = listOf("evening", "alarm").flatMap { mood -> (0 until Turntable.FRAMES).map { "$mood-${it.toString().padStart(2, '0')}.webp" } } + Shield.entries.map { "${it.file}.webp" }
        assertEquals(wanted.toSet(), there)
    }

    @Test
    fun turnsTheShorterWay() {
        assertEquals(-20f, Turntable.nearest(10f, 340f), 0.01f)
        assertEquals(370f, Turntable.nearest(350f, 10f), 0.01f)
        assertEquals(720f, Turntable.nearest(700f, 0f), 0.01f)
        assertEquals(47, Turntable.frame(-7.5f))
        assertEquals(0, Turntable.frame(359f))
    }

    @Test
    fun namesStandOnTheirLandmarks() {
        Stop.entries.drop(1).forEach { stop ->
            val front = Turntable.place(stop, stop.top, Turntable.angle(stop))
            assertEquals(0.5f, front.x, 0.02f)
            assertTrue(front.y in 0.3f..0.8f)
            assertTrue(Turntable.inFront(stop, Turntable.angle(stop)))
            assertTrue(!Turntable.inFront(stop, Turntable.angle(stop) + 180))
        }
    }
}
